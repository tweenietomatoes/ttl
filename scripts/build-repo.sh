#!/usr/bin/env bash
# Builds the apt and rpm repositories that GitHub Pages serves.
#
#   build-repo.sh <packages-dir> <site-dir> [all|apt|rpm]
#
# <packages-dir> holds one directory per release with its .deb and .rpm files.
# Environment:
#   KEY_FPR   fingerprint of the signing key (its secret part is in the gpg keyring)
#   BASE_URL  public address of <site-dir>, no trailing slash
#   PKG_NAME  package to publish; files of any other package are left out
# Tools: gpg, dpkg-deb, apt-ftparchive; for rpm: rpm (rpmkeys, rpmsign), createrepo_c.
set -euo pipefail

in=${1:?packages dir} site=${2:?site dir} what=${3:-all}
: "${KEY_FPR:?}" "${BASE_URL:?}" "${PKG_NAME:?}"

sign() { gpg --batch --yes --digest-algo SHA512 --local-user "$KEY_FPR" "$@"; }

mkdir -p "$site"
gpg --batch --yes --armor --export "$KEY_FPR" > "$site/key.asc"
gpg --batch --yes --export "$KEY_FPR" > "$site/ttl-archive-keyring.gpg"

build_apt() {
  local pool="$site/deb/pool/main" dist="$site/deb/dists/stable" deb pkg ver arch n=0
  mkdir -p "$pool" "$dist/main"
  shopt -s nullglob
  for deb in "$in"/*/*.deb; do
    # nfpm marks the ARMv6 and the ARMv7 build both as armhf. The ARMv6 one
    # runs on every armhf machine (Raspberry Pi Zero and 1 included), so it
    # is the one apt gets.
    case $deb in *_armv7.deb) continue ;; esac
    pkg=$(dpkg-deb -f "$deb" Package)
    [ "$pkg" = "$PKG_NAME" ] || continue
    ver=$(dpkg-deb -f "$deb" Version)
    arch=$(dpkg-deb -f "$deb" Architecture)
    cp "$deb" "$pool/${pkg}_${ver}_${arch}.deb"
    mkdir -p "$dist/main/binary-$arch"
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || { echo "no .deb of $PKG_NAME found in $in" >&2; return 1; }

  local archs=() d
  for d in "$dist"/main/binary-*; do
    arch=${d##*/binary-}
    archs+=("$arch")
    (cd "$site/deb" && apt-ftparchive --arch "$arch" packages pool) > "$d/Packages"
    [ -s "$d/Packages" ] || { echo "empty Packages for $arch" >&2; return 1; }
    gzip -9nk "$d/Packages"
  done

  local release
  release=$(mktemp)
  (cd "$dist" && apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="ttl.space" \
    -o APT::FTPArchive::Release::Label="ttl" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Architectures="${archs[*]}" \
    -o APT::FTPArchive::Release::Description="ttl, the command-line client of ttl.space" \
    release .) > "$release"
  mv "$release" "$dist/Release"
  chmod 644 "$dist/Release"
  sign --clearsign --output "$dist/InRelease" "$dist/Release"
  sign --armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"

  cat > "$site/ttl.sources" <<SRC
Types: deb
URIs: $BASE_URL/deb
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/ttl-archive-keyring.gpg
SRC
  echo "apt: $n packages, architectures: ${archs[*]}"
}

build_rpm() {
  local dir="$site/rpm" db rpm n=0
  mkdir -p "$dir"
  shopt -s nullglob
  for rpm in "$in"/*/*.rpm; do
    [ "$(rpm -qp --nosignature --qf '%{NAME}' "$rpm")" = "$PKG_NAME" ] || continue
    cp "$rpm" "$dir/"
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || { echo "no .rpm of $PKG_NAME found in $in" >&2; return 1; }

  # Every package must carry a signature of our key: dnf and zypper are told
  # to check it. The release files are not signed (nfpm's rpm signature does
  # not verify with rpm 6, Fedora 45), so rpm's own rpmsign signs the copies
  # here; a copy that already verifies is left as it is.
  db=$(mktemp -d)
  rpmkeys --dbpath "$db" --import "$site/key.asc"
  for rpm in "$dir"/*.rpm; do
    if ! rpmkeys --dbpath "$db" --checksig "$rpm" | grep -q 'signatures OK'; then
      rpmsign --define "_gpg_name $KEY_FPR" --addsign "$rpm"
      rpmkeys --dbpath "$db" --checksig "$rpm" | grep -q 'signatures OK' ||
        { echo "signature of ${rpm##*/} does not verify" >&2; return 1; }
    fi
  done
  rm -rf "$db"

  createrepo_c --general-compress-type gz "$dir"
  sign --armor --detach-sign --output "$dir/repodata/repomd.xml.asc" "$dir/repodata/repomd.xml"
  cp "$site/key.asc" "$dir/repodata/repomd.xml.key"

  cat > "$dir/ttl.repo" <<REPO
[ttl]
name=ttl (ttl.space)
baseurl=$BASE_URL/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$BASE_URL/key.asc
REPO
  echo "rpm: $n packages"
}

case $what in
  all) build_apt; build_rpm ;;
  apt) build_apt ;;
  rpm) build_rpm ;;
  *) echo "unknown target: $what" >&2; exit 2 ;;
esac
