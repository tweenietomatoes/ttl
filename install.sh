#!/bin/sh
# ttl installer for macOS, Linux and the BSDs.
#   curl -fsSL https://pkg.ttl.space/install.sh | sh
# Options (environment):
#   TTL_VERSION=1.6.4         install this version instead of the latest
#   TTL_INSTALL_DIR=~/bin     install here instead of /usr/local/bin
# The archive is checked against the release's checksums.txt (SHA-256).
# If cosign is installed, the signature of checksums.txt is checked too.
set -eu

REPO="tweenietomatoes/ttl"
BASE="https://github.com/${REPO}/releases"

say()  { printf '%s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

have curl || fail "curl is required"
have tar  || fail "tar is required"

case "$(uname -s)" in
  Linux)     os=linux ;;
  Darwin)    os=darwin ;;
  FreeBSD)   os=freebsd ;;
  OpenBSD)   os=openbsd ;;
  NetBSD)    os=netbsd ;;
  DragonFly) os=dragonfly ;;
  *) fail "unsupported system: $(uname -s) (see ${BASE})" ;;
esac

case "$(uname -m)" in
  x86_64|amd64)   arch=amd64 ;;
  aarch64|arm64)  arch=arm64 ;;
  armv7*|armv8l)  arch=armv7 ;;
  armv6*)         arch=armv6 ;;
  i386|i486|i586|i686) arch=386 ;;
  riscv64)        arch=riscv64 ;;
  ppc64le)        arch=ppc64le ;;
  s390x)          arch=s390x ;;
  loongarch64)    arch=loong64 ;;
  *) fail "unsupported machine: $(uname -m) (see ${BASE})" ;;
esac
[ "$os" = darwin ] && arch=all

version="${TTL_VERSION:-}"
if [ -z "$version" ]; then
  # The "latest" page redirects to .../releases/tag/vX.Y.Z; no API, no rate limit.
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${BASE}/latest") ||
    fail "could not find the latest release"
  version="${url##*/tag/v}"
fi
version="${version#v}"
case "$version" in
  ''|*[!0-9A-Za-z.+-]*) fail "unexpected version: ${version}" ;;
esac

file="ttl_${version}_${os}_${arch}.tar.gz"
tmp=$(mktemp -d 2>/dev/null || mktemp -d -t ttl)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading ttl ${version} (${os}/${arch})"
curl -fsSL -o "${tmp}/${file}" "${BASE}/download/v${version}/${file}" ||
  fail "no build for ${os}/${arch} in v${version} (see ${BASE})"
curl -fsSL -o "${tmp}/checksums.txt" "${BASE}/download/v${version}/checksums.txt" ||
  fail "could not download checksums.txt"

if have cosign; then
  curl -fsSL -o "${tmp}/checksums.txt.sigstore.json" \
    "${BASE}/download/v${version}/checksums.txt.sigstore.json" ||
    fail "could not download the signature of checksums.txt"
  cosign verify-blob \
    --bundle "${tmp}/checksums.txt.sigstore.json" \
    --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v${version}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "${tmp}/checksums.txt" >/dev/null 2>&1 ||
    fail "the signature of checksums.txt did not verify"
  say "Signature verified (cosign)"
fi

want=$(awk -v f="$file" '$2 == f { print $1 }' "${tmp}/checksums.txt")
[ -n "$want" ] || fail "${file} is not listed in checksums.txt"
if have sha256sum; then
  got=$(sha256sum "${tmp}/${file}" | awk '{ print $1 }')
elif have shasum; then
  got=$(shasum -a 256 "${tmp}/${file}" | awk '{ print $1 }')
elif have sha256; then
  got=$(sha256 -q "${tmp}/${file}")
else
  fail "no SHA-256 tool found (sha256sum, shasum or sha256)"
fi
[ "$got" = "$want" ] || fail "checksum mismatch for ${file}"
say "Checksum verified"

tar -xzf "${tmp}/${file}" -C "$tmp" ttl
chmod 755 "${tmp}/ttl"

dir="${TTL_INSTALL_DIR:-/usr/local/bin}"
if mkdir -p "$dir" 2>/dev/null && [ -w "$dir" ]; then
  mv -f "${tmp}/ttl" "${dir}/ttl"
elif [ -z "${TTL_INSTALL_DIR:-}" ] && have sudo; then
  say "Installing to ${dir} (sudo)"
  sudo mkdir -p "$dir"
  sudo install -m 755 "${tmp}/ttl" "${dir}/ttl"
else
  fail "cannot write to ${dir}; set TTL_INSTALL_DIR to a directory you own"
fi

say "Installed: ${dir}/ttl"
case ":${PATH}:" in
  *":${dir}:"*) ;;
  *) say "Note: ${dir} is not in your PATH" ;;
esac
"${dir}/ttl" version 2>/dev/null || true
