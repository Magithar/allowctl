# allowctl npm package

Install the `allowctl` binary with npm:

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
allowctl completions powershell | Out-String | Invoke-Expression
```

For zsh, add `~/.zfunc` to `fpath` before compinit. For PowerShell, add the completion command to `$PROFILE` to make it persistent.

## Publishing

Versions are synchronized from the workspace `Cargo.toml`. From the repository root:

```sh
node scripts/sync-npm-version.mjs --check
./scripts/package-npm.sh aarch64-apple-darwin x86_64-unknown-linux-gnu
```

The packaging script builds each Rust target, stages the executable in its platform package, and writes tarballs to `packages/npm/dist/`. Publish the platform packages before the root package:

```sh
npm publish packages/npm/platforms/darwin-arm64
npm publish packages/npm
```

Building targets other than the host requires the corresponding Rust target and linker toolchain. Release automation will supply those artifacts.
