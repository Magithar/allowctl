#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
npm_root="$root/packages/npm"
dist="$npm_root/dist"

cd "$root"
node "$root/scripts/sync-npm-version.mjs" --check

if [[ $# -eq 0 ]]; then
  host="$(rustc -vV | awk '/^host:/ { print $2 }')"
  targets=("$host")
else
  targets=("$@")
fi

target_dir="${CARGO_TARGET_DIR:-$root/target}"
if [[ "$target_dir" != /* ]]; then
  target_dir="$root/$target_dir"
fi

mkdir -p "$dist"

for target in "${targets[@]}"; do
  case "$target" in
    aarch64-apple-darwin) platform="darwin-arm64" ;;
    x86_64-apple-darwin) platform="darwin-x64" ;;
    aarch64-unknown-linux-musl | aarch64-unknown-linux-gnu) platform="linux-arm64" ;;
    x86_64-unknown-linux-musl | x86_64-unknown-linux-gnu) platform="linux-x64" ;;
    aarch64-pc-windows-msvc) platform="win32-arm64" ;;
    x86_64-pc-windows-msvc) platform="win32-x64" ;;
    *)
      echo "unsupported npm target: $target" >&2
      exit 1
      ;;
  esac

  if [[ "${ALLOWCTL_NPM_NO_BUILD:-0}" != "1" ]]; then
    cargo build --release --locked --target "$target"
  fi

  case "$target" in
    *windows*) executable="allowctl.exe" ;;
    *) executable="allowctl" ;;
  esac
  source="$target_dir/$target/release/$executable"
  if [[ ! -f "$source" ]]; then
    echo "missing release binary: $source" >&2
    exit 1
  fi

  package_dir="$npm_root/platforms/$platform"
  mkdir -p "$package_dir/bin"
  install -m 0755 "$source" "$package_dir/bin/$executable"
  install -m 0644 "$root/LICENSE" "$package_dir/LICENSE"
  npm pack "$package_dir" --pack-destination "$dist"
done

install -m 0644 "$root/LICENSE" "$npm_root/LICENSE"
npm pack "$npm_root" --pack-destination "$dist"
