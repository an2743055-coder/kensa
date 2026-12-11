#!/bin/sh
# Installs kensa on Linux or macOS.
#
#   curl -sSfL https://raw.githubusercontent.com/an2743055-coder/kensa/main/install.sh | sh
#   ./install.sh                  # from a clone: builds this checkout if Go is installed
#
# Options (also as environment variables):
#   --version vX.Y.Z   KENSA_VERSION      release to download (default: the latest)
#   --dir DIR          KENSA_INSTALL_DIR  where to put kensa (default: ~/.local/bin)
#   --download                            download a release even inside a clone
#
# A downloaded binary is checked against the release's checksums.txt before
# it is installed.
set -eu

repo=an2743055-coder/kensa
version=${KENSA_VERSION:-}
dir=${KENSA_INSTALL_DIR:-$HOME/.local/bin}
force_download=

while [ $# -gt 0 ]; do
  case $1 in
    --version) version=$2; shift 2 ;;
    --dir) dir=$2; shift 2 ;;
    --download) force_download=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

say() { printf 'kensa: %s\n' "$*" >&2; }
fail() { say "$*"; exit 1; }

mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Inside a clone (this script next to cmd/kensa) with Go: build that source.
src=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)
if [ -z "$force_download" ] && [ -z "$version" ] && [ -n "$src" ] && [ -d "$src/cmd/kensa" ] && command -v go >/dev/null 2>&1; then
  v=$(git -C "$src" describe --tags --always --dirty 2>/dev/null || echo v0.0.0-dev)
  say "building $v from $src"
  (cd "$src" && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/$repo/internal/report.Version=$v" \
    -o "$tmp/kensa" ./cmd/kensa)
else
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "unsupported system $(uname -s); on Windows use install.ps1" ;;
  esac
  case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail "unsupported CPU $(uname -m)" ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    fetch() { curl -sSfL "$1" -o "$2"; }
  elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -q "$1" -O "$2"; }
  else
    fail "needs curl or wget"
  fi
  if [ -n "$version" ]; then
    base="https://github.com/$repo/releases/download/$version"
  else
    base="https://github.com/$repo/releases/latest/download"
  fi
  asset="kensa_${os}_${arch}"
  say "downloading $asset (${version:-latest})"
  fetch "$base/$asset" "$tmp/$asset" || fail "download failed: $base/$asset"
  fetch "$base/checksums.txt" "$tmp/checksums.txt" || fail "download failed: $base/checksums.txt"

  want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/checksums.txt")
  [ -n "$want" ] || fail "$asset is not in checksums.txt"
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$asset" | awk '{ print $1 }')
  else
    got=$(shasum -a 256 "$tmp/$asset" | awk '{ print $1 }')
  fi
  [ "$got" = "$want" ] || fail "checksum mismatch for $asset (got $got, want $want)"
  mv "$tmp/$asset" "$tmp/kensa"
fi

chmod +x "$tmp/kensa"
mv "$tmp/kensa" "$dir/kensa"
say "installed $("$dir/kensa" version) to $dir/kensa"

case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH, for example: echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile" ;;
esac
