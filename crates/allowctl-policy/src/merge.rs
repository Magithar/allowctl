//! Taking allowctl's change back out of a settings file that was edited since.
//!
//! `before` is the file as allowctl found it, `after` is what it wrote, and
//! `current` is the file now. The result is `before` with the later edits, the
//! difference between `after` and `current`, kept.

use std::path::Path;

use allowctl_core::jsonc;
use serde_json::{Map, Value as Json};
use toml_edit::{Array, DocumentMut, Item, TableLike};

#[derive(Debug)]
pub struct Merged {
    /// `None` when nothing is left of a file that allowctl created.
    pub text: Option<String>,
    /// Settings that allowctl and someone else both changed. The newer value
    /// stays.
    pub kept: Vec<String>,
}

/// `None` if the edits can't be told apart from allowctl's own.
pub fn take_back(path: &Path, before: Option<&str>, after: &str, current: &str) -> Option<Merged> {
    match path.extension()?.to_str()? {
        "json" | "jsonc" => json(before, after, current),
        "toml" => toml(before, after, current),
        _ => None,
    }
}

fn json(before: Option<&str>, after: &str, current: &str) -> Option<Merged> {
    let object = |text: &str| jsonc::parse(text).ok().filter(Json::is_object);
    let old = object(before.unwrap_or("{}"))?;
    let after = object(after)?;
    let now = object(current)?;
    let mut kept = Vec::new();
    let merged =
        json_value(Some(&old), Some(&after), Some(&now), "", &mut kept).unwrap_or_else(empty);

    let text = if before.is_none() && merged == empty() {
        None
    } else if serde_json::from_str::<Json>(current).is_ok() {
        // No comments to lose. With no edits left, the original comes back exactly.
        match before {
            Some(before) if merged == old => Some(before.to_string()),
            _ => Some(jsonc::format_like(&merged, before.or(Some(current))).ok()?),
        }
    } else {
        let mut text = current.to_string();
        let keys: Vec<&String> = now
            .as_object()?
            .keys()
            .chain(merged.as_object()?.keys())
            .collect();
        for key in keys {
            let value = merged.get(key);
            if jsonc::parse(&text).ok()?.get(key) != value {
                text = match value {
                    Some(value) => jsonc::set_key(&text, key, value)?,
                    None => jsonc::remove_key(&text, key)?,
                };
            }
        }
        // The file is the user's, so check the edit before it is written.
        if jsonc::parse(&text).ok()? != merged {
            return None;
        }
        Some(text)
    };
    Some(Merged { text, kept })
}

fn empty() -> Json {
    Json::Object(Map::new())
}

fn json_value(
    before: Option<&Json>,
    after: Option<&Json>,
    now: Option<&Json>,
    name: &str,
    kept: &mut Vec<String>,
) -> Option<Json> {
    if now == after {
        return before.cloned();
    }
    if after == before || now == before {
        return now.cloned();
    }
    let all = |test: fn(&Json) -> bool| [before, after, now].into_iter().flatten().all(test);
    if all(Json::is_object) {
        let key_of =
            |value: Option<&Json>, key: &str| value.and_then(|value| value.get(key)).cloned();
        let mut merged = Map::new();
        let keys = [now, before]
            .into_iter()
            .flatten()
            .filter_map(Json::as_object)
            .flat_map(Map::keys);
        for key in keys {
            if merged.contains_key(key) {
                continue;
            }
            let name = join(name, key);
            let value = json_value(
                key_of(before, key).as_ref(),
                key_of(after, key).as_ref(),
                key_of(now, key).as_ref(),
                &name,
                kept,
            );
            if let Some(value) = value {
                merged.insert(key.clone(), value);
            }
        }
        // allowctl added this one to hold its own settings.
        return (before.is_some() || !merged.is_empty()).then_some(Json::Object(merged));
    }
    if all(Json::is_array) {
        let items =
            |value: Option<&Json>| value.and_then(Json::as_array).cloned().unwrap_or_default();
        let merged = list(items(before), &items(after), items(now));
        return (before.is_some() || !merged.is_empty()).then_some(Json::Array(merged));
    }
    kept.push(name.to_string());
    now.cloned()
}

/// `before`, without what was deleted since, then what was added since.
fn list<T: PartialEq>(before: Vec<T>, after: &[T], now: Vec<T>) -> Vec<T> {
    let deleted = |item: &T| after.contains(item) && !now.contains(item);
    let mut merged: Vec<T> = Vec::new();
    let mut added = Vec::new();
    let keep: Vec<bool> = before.iter().map(|item| !deleted(item)).collect();
    for item in now {
        if !after.contains(&item) && !before.contains(&item) {
            added.push(item);
        }
    }
    for (item, keep) in before.into_iter().zip(keep) {
        if keep {
            merged.push(item);
        }
    }
    merged.extend(added);
    merged
}

fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

fn toml(before: Option<&str>, after: &str, current: &str) -> Option<Merged> {
    let old: DocumentMut = before.unwrap_or("").parse().ok()?;
    let after: DocumentMut = after.parse().ok()?;
    let mut now: DocumentMut = current.parse().ok()?;
    let mut kept = Vec::new();
    toml_table(
        Some(old.as_table()),
        Some(after.as_table()),
        now.as_table_mut(),
        "",
        &mut kept,
    )?;
    let text = now.to_string();
    text.parse::<DocumentMut>().ok()?;
    let gone = before.is_none() && text.trim().is_empty();
    Some(Merged {
        text: (!gone).then_some(text),
        kept,
    })
}

/// Edits `now` in place, so comments and layout stay. `None` if it can't.
fn toml_table(
    before: Option<&dyn TableLike>,
    after: Option<&dyn TableLike>,
    now: &mut dyn TableLike,
    name: &str,
    kept: &mut Vec<String>,
) -> Option<()> {
    let mut keys: Vec<String> = Vec::new();
    for table in [Some(&*now), before, after].into_iter().flatten() {
        for (key, _) in table.iter() {
            if !keys.iter().any(|known| known == key) {
                keys.push(key.to_string());
            }
        }
    }
    for key in keys {
        let old = before.and_then(|table| table.get(&key));
        let wrote = after.and_then(|table| table.get(&key));
        let same = |a: Option<&Item>, b: Option<&Item>| a.map(plain) == b.map(plain);
        let current = now.get(&key);
        if same(current, wrote) {
            if !same(old, wrote) {
                put(now, &key, old);
            }
            continue;
        }
        if same(wrote, old) || same(current, old) {
            continue;
        }
        let name = join(name, &key);
        let all = |test: fn(&Item) -> bool| [old, wrote, current].into_iter().flatten().all(test);
        if current.is_some() && all(Item::is_table_like) {
            let inner = now.get_mut(&key)?.as_table_like_mut()?;
            toml_table(
                old.and_then(Item::as_table_like),
                wrote.and_then(Item::as_table_like),
                inner,
                &name,
                kept,
            )?;
            if inner.is_empty() && old.is_none() {
                now.remove(&key);
            }
        } else if current.is_some() && all(Item::is_array) {
            let items = |item: Option<&Item>| -> Vec<Json> {
                match item.map(plain) {
                    Some(Json::Array(items)) => items,
                    _ => Vec::new(),
                }
            };
            let wanted = list(items(old), &items(wrote), items(current));
            // Take each value from where it was written, to keep its form.
            let mut array = Array::new();
            for value in wanted {
                let found = [old, current]
                    .into_iter()
                    .flatten()
                    .filter_map(Item::as_array)
                    .flat_map(Array::iter)
                    .find(|item| plain(&Item::Value((*item).clone())) == value)?;
                let mut found = found.clone();
                found.decor_mut().clear();
                array.push_formatted(found);
            }
            if array.is_empty() && old.is_none() {
                now.remove(&key);
            } else {
                array.fmt();
                *now.get_mut(&key)? = toml_edit::value(array);
            }
        } else if [old, wrote, current]
            .into_iter()
            .flatten()
            .any(Item::is_array_of_tables)
        {
            return None;
        } else {
            kept.push(name);
        }
    }
    Some(())
}

fn put(table: &mut dyn TableLike, key: &str, item: Option<&Item>) {
    match (item, table.get_mut(key)) {
        (None, _) => {
            table.remove(key);
        }
        (Some(Item::Value(new)), Some(Item::Value(known))) => {
            // A comment after the value belongs to the line, not the value.
            let decor = known.decor().clone();
            *known = new.clone();
            *known.decor_mut() = decor;
        }
        (Some(item), _) => {
            table.insert(key, item.clone());
        }
    }
}

/// An item without its comments and layout, for comparing.
fn plain(item: &Item) -> Json {
    use toml_edit::Value;
    fn table(table: &dyn TableLike) -> Json {
        // Sorted: the order of keys means nothing.
        let mut entries: Vec<(String, Json)> = table
            .iter()
            .map(|(key, item)| (key.to_string(), plain(item)))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Json::Object(entries.into_iter().collect())
    }
    match item {
        Item::None => Json::Null,
        Item::Table(inner) => table(inner),
        Item::ArrayOfTables(tables) => tables.iter().map(|inner| table(inner)).collect(),
        Item::Value(Value::InlineTable(inner)) => table(inner),
        Item::Value(Value::Array(items)) => items
            .iter()
            .map(|value| plain(&Item::Value(value.clone())))
            .collect(),
        Item::Value(Value::String(text)) => Json::from(text.value().as_str()),
        Item::Value(Value::Boolean(on)) => Json::from(*on.value()),
        Item::Value(Value::Integer(number)) => Json::from(*number.value()),
        Item::Value(Value::Float(number)) => Json::from(*number.value()),
        // Kept apart from a string that looks the same.
        Item::Value(Value::Datetime(time)) => {
            serde_json::json!({ "datetime": time.value().to_string() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn undo(name: &str, before: Option<&str>, after: &str, now: &str) -> Merged {
        take_back(Path::new(name), before, after, now).expect("merged")
    }

    #[test]
    fn json_edits_survive_and_the_rest_goes_back() {
        let before = r#"{"theme":"dark","permissions":{"allow":["Bash","Read"],"defaultMode":"bypassPermissions"}}"#;
        let after = r#"{"theme":"dark","permissions":{"allow":["Read"],"defaultMode":"default","deny":["Bash","Write"]}}"#;
        let now = r#"{"theme":"light","permissions":{"allow":["New"],"defaultMode":"default","deny":["Bash","Write","Mine"]},"x":1}"#;
        let merged = undo("s.json", Some(before), after, now);
        assert!(merged.kept.is_empty());
        assert_eq!(
            jsonc::parse(&merged.text.unwrap()).unwrap(),
            json!({"theme":"light","permissions":{"allow":["Bash","New"],"defaultMode":"bypassPermissions","deny":["Mine"]},"x":1})
        );
        // A setting both changed keeps the newer value, and is named.
        let merged = undo(
            "s.json",
            Some(before),
            after,
            &after.replace("default\"", "plan\""),
        );
        assert_eq!(merged.kept, ["permissions.defaultMode"]);
    }

    #[test]
    fn reformatting_alone_gives_the_original_bytes_back() {
        let before = "{ \"permissions\": {\"allow\":[\"Bash\"]} }";
        let merged = undo(
            "s.json",
            Some(before),
            r#"{"permissions":{"allow":[]}}"#,
            "{\"permissions\":\n{\"allow\":[ ]}}",
        );
        assert_eq!(merged.text.as_deref(), Some(before));
    }

    #[test]
    fn a_file_allowctl_created_goes_unless_something_was_added() {
        let after = r#"{"permissions":{"deny":["Bash"]}}"#;
        assert_eq!(undo("s.json", None, after, &format!(" {after}")).text, None);
        let now = r#"{"permissions":{"deny":["Bash"]},"theme":"dark"}"#;
        let text = undo("s.json", None, after, now).text.unwrap();
        assert_eq!(jsonc::parse(&text).unwrap(), json!({"theme":"dark"}));
    }

    #[test]
    fn comments_in_jsonc_stay() {
        let before = "{\n  // mine\n  \"a\": 1\n}\n";
        let after = "{\n  // mine\n  \"a\": 1,\n  \"policies\": [\"deny\"]\n}\n";
        let now = "{\n  // mine\n  \"a\": 1,\n  // new\n  \"policies\": [\"deny\"],\n  \"b\": 2 // two\n}\n";
        let text = undo("o.jsonc", Some(before), after, now).text.unwrap();
        assert!(
            text.contains("// mine") && text.contains("// new") && text.contains("// two"),
            "{text}"
        );
        assert_eq!(jsonc::parse(&text).unwrap(), json!({"a":1,"b":2}));
    }

    #[test]
    fn toml_edits_and_comments_survive() {
        let before = "# top\nsandbox_mode = \"danger-full-access\" # why\nlist = [\"a\", \"b\"]\n\n[projects.\"/gone\"]\ntrust_level = \"trusted\"\n";
        let after = "# top\nsandbox_mode = \"read-only\" # why\nlist = [\"a\"]\napproval_policy = \"on-request\"\n";
        let now = "# top\nsandbox_mode = \"read-only\" # why\nlist = [\"a\", \"c\"]\napproval_policy = \"on-request\"\n# added\nmodel = \"x\"\n\n[projects.\"/new\"]\ntrust_level = \"trusted\"\n";
        let merged = undo("c.toml", Some(before), after, now);
        let text = merged.text.unwrap();
        assert!(merged.kept.is_empty());
        for line in [
            "# top",
            "\"danger-full-access\" # why",
            "[\"a\", \"b\", \"c\"]",
            "# added\nmodel = \"x\"",
            "[projects.\"/new\"]",
            "[projects.\"/gone\"]",
        ] {
            assert!(text.contains(line), "missing {line} in\n{text}");
        }
        assert!(!text.contains("approval_policy"), "{text}");
    }

    #[test]
    fn what_cannot_be_told_apart_is_refused() {
        let path = Path::new("c.toml");
        assert!(take_back(path, Some(""), "a = 1", "a = = 1").is_none());
        assert!(take_back(path, None, "[[rule]]\na = 1", "[[rule]]\na = 2").is_none());
        assert!(take_back(Path::new("s.json"), Some("{}"), "{}", "[]").is_none());
    }
}
