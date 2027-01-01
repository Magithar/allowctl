# Other ways to install allowctl

The usual way is `npm install --global allowctl`; see the [README](../README.md#install).

**Try it without installing** (Node.js 18 or newer):

```sh
npx allowctl scan --all
```

**Without Node.js, on macOS or Linux:** paste this in a terminal. It downloads allowctl from [GitHub Releases](https://github.com/Magithar/allowctl/releases), checks the file, and asks for your password to put it in `/usr/local/bin`:

```sh
file="allowctl-v0.2.1-$(uname -m | sed 's/arm64/aarch64/')-$(uname -s | sed 's/Darwin/apple-darwin/; s/Linux/unknown-linux-musl/')"
url="https://github.com/Magithar/allowctl/releases/download/v0.2.1"
curl -fsSLO "$url/$file.tar.gz" &&
  curl -fsSL "$url/SHA256SUMS" | grep "$file" | shasum -a 256 -c &&
  tar -xzf "$file.tar.gz" &&
  sudo mkdir -p /usr/local/bin &&
  sudo mv "$file/allowctl" /usr/local/bin/
```

**Download by hand:** get the archive for your computer from [GitHub Releases](https://github.com/Magithar/allowctl/releases), check it against `SHA256SUMS`, and put the `allowctl` program from it in a folder on your `PATH`. Each archive has a build provenance attestation you can check with `gh attestation verify <archive> --repo Magithar/allowctl`.

<details>
<summary>macOS says Apple cannot verify the downloaded file</summary>

On macOS, the binaries are not yet signed with an Apple Developer ID. An archive downloaded in a browser is quarantined, and Gatekeeper refuses to run the binary, saying Apple cannot verify it. Installs with npm, `curl`, or `gh release download` do not set the quarantine flag and are not affected. If you downloaded in a browser, check the archive against `SHA256SUMS` first, then remove the quarantine flag from the extracted binary:

```sh
xattr -d com.apple.quarantine ./allowctl
```

</details>

| Computer | Archive ends in |
| --- | --- |
| Mac, Apple silicon | `aarch64-apple-darwin.tar.gz` |
| Mac, Intel | `x86_64-apple-darwin.tar.gz` |
| Linux, arm64 | `aarch64-unknown-linux-musl.tar.gz` |
| Linux, x64 | `x86_64-unknown-linux-musl.tar.gz` |
| Windows, arm64 (experimental) | `aarch64-pc-windows-msvc.zip` |
| Windows, x64 (experimental) | `x86_64-pc-windows-msvc.zip` |

**From source**, with [Rust](https://rustup.rs) 1.89 or newer:

```sh
cargo install --locked --git https://github.com/Magithar/allowctl allowctl
```

**From a checkout** of this repository:

```sh
cargo install --locked --path crates/allowctl-cli
```

**Agent Skill.** The repository also ships a skill that teaches coding agents to check and reduce permissions, and to change nothing unless you ask. See [skills/README.md](../skills/README.md) to install it.

## Command not found after installing with Cargo

Your terminal doesn't know where Cargo installs programs. Run this once, then try again (on Linux, use `~/.bashrc` instead of `~/.zshrc`):

```sh
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```
