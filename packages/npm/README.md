# allowctl npm package

Install the `allowctl` binary with npm. See the [allowctl README](https://github.com/Magithar/allowctl#readme) for what it does and your first run.

```sh
npm install --global allowctl
# or run without installing
npx allowctl scan --all
```

The root package contains a small Node wrapper. Prebuilt binaries are published as optional platform packages, so npm installs only the binary for the current OS and architecture:

| Platform | Package |
| --- | --- |
| macOS arm64 | `@allowctl/cli-darwin-arm64` |
| macOS x64 | `@allowctl/cli-darwin-x64` |
| Linux arm64 (static, any distribution) | `@allowctl/cli-linux-arm64` |
| Linux x64 (static, any distribution) | `@allowctl/cli-linux-x64` |
| Windows arm64 (experimental) | `@allowctl/cli-win32-arm64` |
| Windows x64 (experimental) | `@allowctl/cli-win32-x64` |

There is no install script and no network access during install. If optional dependencies are disabled, the wrapper cannot find a binary and fails with instructions. For local development, set `ALLOWCTL_BINARY` to a built binary. The wrapper then runs that file instead of the packaged binary and says so on stderr; anything that can set your environment can point it at a different program, so do not set it outside development:

```sh
cargo build --release
ALLOWCTL_BINARY=target/release/allowctl node packages/npm/bin/allowctl.js --version
```

Node.js 18 or newer is required. The npm package only launches the Rust binary; all scanning, policy, and state behavior is implemented by allowctl itself.

## Shell completions

Generate completions from the installed binary:

```sh
allowctl completions bash > ~/.local/share/bash-completion/completions/allowctl
allowctl completions zsh > ~/.zfunc/_allowctl
allowctl completions fish > ~/.config/fish/completions/allowctl.fish
```

In PowerShell:

```powershell
allowctl completions powershell | Out-String | Invoke-Expression
```

Add the PowerShell command to `$PROFILE` to make it persistent. For zsh, add `~/.zfunc` to `fpath` before compinit.

## Publishing

Releases are published by `.github/workflows/release.yml`: run from a version tag with `publish` checked, it waits for approval and drafts the GitHub Release. With `npm` checked too, it waits for a second approval, then publishes the platform packages followed by the root package. That needs npm to trust the workflow, which npm allows only once the packages exist, so the first version is published by hand from the tarballs the workflow built.

To build the tarballs locally, from the repository root (versions come from the workspace `Cargo.toml`):

```sh
node scripts/sync-npm-version.mjs --check
./scripts/package-npm.sh aarch64-apple-darwin x86_64-unknown-linux-musl
```

The packaging script builds each Rust target, stages the executable in its platform package, and writes tarballs to `packages/npm/dist/`. Building targets other than the host requires the corresponding Rust target and linker toolchain. If you ever publish by hand, publish the platform packages before the root package.
