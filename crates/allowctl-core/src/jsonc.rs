//! JSON with comments and trailing commas, edited without disturbing the rest
//! of the file.

use serde_json::Value;

/// Blanks comments with spaces, so byte offsets still match the original.
fn blank_comments(text: &str) -> String {
    let mut bytes = text.as_bytes().to_vec();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => index = string_end(&bytes, index),
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    bytes[index] = b' ';
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                let end = text[index + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |offset| index + 2 + offset + 2);
                for byte in &mut bytes[index..end] {
                    if *byte != b'\n' {
                        *byte = b' ';
                    }
                }
                index = end;
            }
            _ => index += 1,
        }
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// The offset just past the string that opens at `start`.
fn string_end(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

/// Blanks comments and trailing commas.
fn plain(text: &str) -> String {
    let mut bytes = blank_comments(text).into_bytes();
    let mut comma = None;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                comma = None;
                index = string_end(&bytes, index);
                continue;
            }
            b',' => comma = Some(index),
            b'}' | b']' => {
                if let Some(comma) = comma.take() {
                    bytes[comma] = b' ';
                }
            }
            byte if byte.is_ascii_whitespace() => {}
            _ => comma = None,
        }
        index += 1;
    }
    String::from_utf8(bytes).unwrap_or_default()
}

pub fn parse(text: &str) -> serde_json::Result<Value> {
    // OpenCode accepts a byte order mark, and reads a blank file as no settings.
    let clean = plain(text).replacen('\u{feff}', "   ", 1);
    if clean.trim().is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_str(&clean)
}

/// Sets one top-level key of the object in `text`, leaving every other byte as
/// it was. `None` if `text` is not a JSON object.
pub fn set_key(text: &str, key: &str, value: &Value) -> Option<String> {
    if !parse(text).ok()?.is_object() {
        return None;
    }
    let rendered = serde_json::to_string_pretty(value)
        .ok()?
        .replace('\n', "\n  ");
    let clean = plain(text);
    if let Some((start, end)) = value_span(&clean, key) {
        return Some(format!("{}{rendered}{}", &text[..start], &text[end..]));
    }
    let close = clean.rfind('}')?;
    // Keep a trailing comma the user already wrote.
    let commented = blank_comments(text);
    let last = commented[..close].trim_end().len();
    let comma = match commented.as_bytes().get(last.checked_sub(1)?) {
        Some(b'{' | b',') => "",
        _ => ",",
    };
    let name = serde_json::to_string(key).ok()?;
    let between = text[last..close].trim_end();
    Some(format!(
        "{}{comma}{between}\n  {name}: {rendered}\n{}",
        &text[..last],
        &text[close..]
    ))
}

/// Removes one top-level key, leaving comments and every other key as they were.
/// `None` if it is not there.
pub fn remove_key(text: &str, key: &str) -> Option<String> {
    parse(text).ok()?.get(key)?;
    let clean = plain(text);
    let (value, end) = value_span(&clean, key)?;
    let start = clean[..value].trim_end().strip_suffix(':')?.trim_end();
    // Back over the name: its opening quote is the first one that closes here.
    let start = clean[..start.len()]
        .match_indices('"')
        .map(|(index, _)| index)
        .find(|index| {
            string_end(clean.as_bytes(), *index) == start.len()
                && serde_json::from_str::<String>(&clean[*index..start.len()])
                    .is_ok_and(|name| name == key)
        })?;
    let commented = blank_comments(text);
    let rest = &commented[end..];
    let mut out = text.to_string();
    if rest.trim_start().starts_with(',') {
        let comma = end + rest.len() - rest.trim_start().len();
        out.replace_range(comma..=comma, "");
        out.replace_range(start..end, "");
    } else {
        out.replace_range(start..end, "");
        // It was the last one, so the comma before it goes too.
        let before = commented[..start].trim_end();
        if before.ends_with(',') {
            out.replace_range(before.len() - 1..before.len(), "");
        }
    }
    // A line that held nothing else goes with it.
    let line = out[..start].rfind('\n').map_or(0, |index| index + 1);
    let line_end = out[start..].find('\n').map(|index| start + index + 1);
    if let Some(line_end) = line_end.filter(|end| line > 0 && out[line..*end].trim().is_empty()) {
        out.replace_range(line..line_end, "");
    }
    Some(out)
}

/// Where the value of a top-level `key` lies. The last one wins, as in parsing.
fn value_span(clean: &str, key: &str) -> Option<(usize, usize)> {
    let bytes = clean.as_bytes();
    let mut found = None;
    let mut index = clean.find('{')? + 1;
    loop {
        while bytes
            .get(index)
            .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b',')
        {
            index += 1;
        }
        if bytes.get(index) != Some(&b'"') {
            return found;
        }
        let name_end = string_end(bytes, index);
        let name: String = serde_json::from_str(clean.get(index..name_end)?).ok()?;
        let start = name_end + clean[name_end..].find(':')? + 1;
        let start = start + (clean[start..].len() - clean[start..].trim_start().len());
        let mut depth = 0usize;
        index = start;
        while let Some(byte) = bytes.get(index) {
            match byte {
                b'"' => {
                    index = string_end(bytes, index);
                    continue;
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' if depth == 0 => break,
                b'}' | b']' => depth -= 1,
                b',' if depth == 0 => break,
                _ => {}
            }
            index += 1;
        }
        if name == key {
            found = Some((start, start + clean[start..index].trim_end().len()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEXT: &str = "{\n  // é, \"theme\": 1, }\n  \"url\": \"http://x/*y*/\", /* a, } */\n  \"theme\": { \"a\": [1, 2,], }, // keep\n}\n";

    #[test]
    fn parses_comments_and_trailing_commas() {
        let value = parse(TEXT).unwrap();
        assert_eq!(
            value,
            json!({ "url": "http://x/*y*/", "theme": { "a": [1, 2] } })
        );
        assert!(parse("{\"a\": 1 \"b\": 2}").is_err());
        assert!(parse("{\"a\": \"unfinished}").is_err());
    }

    #[test]
    fn sets_a_key_and_keeps_everything_else() {
        let replaced = set_key(TEXT, "theme", &json!("dark")).unwrap();
        assert_eq!(replaced, TEXT.replace("{ \"a\": [1, 2,], }", "\"dark\""));

        for text in [
            TEXT,
            "{}",
            "{ \"a\": 1 }",
            "{\n  \"a\": 1 // no comma, here\n}\n",
            "{\n  // only a comment }\n}",
        ] {
            let added = set_key(text, "new", &json!(["x"])).unwrap();
            let mut expected = parse(text).unwrap();
            expected["new"] = json!(["x"]);
            assert_eq!(parse(&added).unwrap(), expected, "{added}");
            for comment in ["keep", "no comma, here", "only a comment }"] {
                assert_eq!(text.contains(comment), added.contains(comment), "{added}");
            }
        }
        assert!(set_key("[]", "a", &json!(1)).is_none());
        assert!(set_key("{ nope", "a", &json!(1)).is_none());
    }

    /// Many generated files: an edit must change that key and nothing else.
    #[test]
    fn edits_survive_generated_files() {
        let mut seed = 7u64;
        let mut next = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        let gaps = [
            "",
            " ",
            "\n",
            "\r\n\t",
            "/* , } ] \" */",
            "// \"a\": { é,\n",
            "/**/",
        ];
        let values = [
            "1",
            "null",
            "\"x\"",
            "\"\\\"},//\"",
            "\"\\\\\"",
            "{}",
            "[]",
            "[1,]",
            "[{\"a\":[2]}, 3]",
            "{\"b\":{\"new\":1,},}",
            "\"/* é */\"",
        ];
        let keys = ["a", "b", "new", "q\\\"t", "//"];
        for _ in 0..20_000 {
            let mut text = format!("{}{{", gaps[next(gaps.len())]);
            let members = next(4);
            for index in 0..members {
                let mut gap = || gaps[next(gaps.len())];
                let (g1, g2, g3, g4) = (gap(), gap(), gap(), gap());
                let (key, value) = (keys[next(keys.len())], values[next(values.len())]);
                let comma = index + 1 < members || next(2) == 0;
                text += &format!(
                    "{g1}\"{key}\"{g2}:{g3}{value}{g4}{}",
                    if comma { "," } else { "" }
                );
            }
            text += &format!("{}}}{}", gaps[next(gaps.len())], gaps[next(gaps.len())]);

            let mut expected = parse(&text).unwrap_or_else(|error| panic!("{error}: {text}"));
            let key = ["a", "new", "zz"][next(3)];
            let edited = set_key(&text, key, &json!({ "k": [1, "}"] })).unwrap();
            expected[key] = json!({ "k": [1, "}"] });
            let parsed = parse(&edited).unwrap_or_else(|error| panic!("{error}: {edited}"));
            assert_eq!(parsed, expected, "{text}\n=>\n{edited}");
        }
    }
}
