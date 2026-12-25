# The npm package

How `packages/npm` works, for contributors. To install allowctl, see the [README](../README.md#install).

The root package, `allowctl`, contains a small Node wrapper. Prebuilt binaries are optional platform packages, so npm installs only the one for the current OS and architecture:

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

All scanning, policy, and state behavior is in the Rust binary.

## Publishing

Releases are published by `.github/workflows/release.yml`: run from a version tag with `publish` checked, it waits for approval and drafts the GitHub Release. With `npm` checked too, it waits for a second approval, then publishes the platform packages followed by the root package. That needs npm to trust the workflow for each of the seven packages, which is not set up yet. Until then, run it without `npm` and publish the tarballs it built by hand.

To build the tarballs locally, from the repository root (versions come from the workspace `Cargo.toml`):

```sh
node scripts/sync-npm-version.mjs --check
./scripts/package-npm.sh aarch64-apple-darwin x86_64-unknown-linux-musl
```

The packaging script builds each Rust target, stages the executable in its platform package, and writes tarballs to `packages/npm/dist/`. Building targets other than the host requires the corresponding Rust target and linker toolchain. If you ever publish by hand, publish the platform packages before the root package.
