#!/bin/sh
# Assemble a distroless-style root filesystem for compiled Rust and Go apps.
#
# Runs as root in a throwaway stage built FROM the hardened base. Packages are
# downloaded from the Ubuntu archive and *extracted* into $ROOT (no maintainer
# scripts run, no shell or package manager ends up in the image). A real dpkg
# status database and per-package file lists are written so SBOM generators
# and CVE scanners inventory the image exactly.
#
# Contents: glibc, libgcc_s (Rust unwinding), OpenSSL libssl3/libcrypto3 and
# their zlib/zstd deps, CA certificates, tzdata, netbase, os-release, a
# nonroot user. Nothing else.
set -eu

ROOT="${ROOT:-/rootfs}"
NONROOT_UID="${NONROOT_UID:-65532}"
NONROOT_GID="${NONROOT_GID:-65532}"
export DEBIAN_FRONTEND=noninteractive

log() { printf '[minimal] %s\n' "$*"; }

# Explicit allow-list. Deliberately NOT included even though apt lists them as
# dependencies (they only serve maintainer scripts or optional features):
#   awk, libcrypt1 (base-files), debconf (tzdata, ca-certificates),
#   openssl CLI (ca-certificates), openssl-provider-legacy (libssl3t64),
#   libc-gconv-modules-extra (libc6).
GCC_BASE="$(apt-cache depends libgcc-s1 | awk '/Depends: gcc-[0-9]+-base/ {print $2; exit}')"
PKGS="base-files netbase tzdata libc6 libgcc-s1 ${GCC_BASE} libssl3t64 libzstd1 zlib1g ca-certificates"

apt-get update -qq
work="$(mktemp -d)"
cd "$work"
log "downloading: $PKGS"
# shellcheck disable=SC2086
apt-get download -qq $PKGS

mkdir -p "$ROOT/var/lib/dpkg/info" "$ROOT/etc" "$ROOT/tmp" "$ROOT/home/nonroot"
: > "$ROOT/var/lib/dpkg/status"
for deb in ./*.deb; do
  pkg="$(dpkg-deb -f "$deb" Package)"
  arch="$(dpkg-deb -f "$deb" Architecture)"
  log "extracting $pkg $(dpkg-deb -f "$deb" Version) ($arch)"
  dpkg-deb -x "$deb" "$ROOT"
  # dpkg status entry: the package's control fields + installed state.
  {
    dpkg-deb -f "$deb" | grep -v '^Status:'
    echo "Status: install ok installed"
    echo
  } >> "$ROOT/var/lib/dpkg/status"
  # File ownership. Syft maps files to packages through info/<pkg>.md5sums
  # (and conffiles); without them it falls back to ELF package notes and
  # reports duplicate, context-free "openssl"/"zlib"/"libzstd" packages that
  # Grype matches against far more CVEs. Write them exactly as dpkg would.
  base="$pkg"
  [ "$arch" = "all" ] || base="$pkg:$arch"
  ctrl="$(mktemp -d)"
  dpkg-deb -e "$deb" "$ctrl"
  for f in md5sums conffiles; do
    [ -f "$ctrl/$f" ] && cp "$ctrl/$f" "$ROOT/var/lib/dpkg/info/$base.$f"
  done
  rm -rf "$ctrl"
  dpkg-deb -c "$deb" | awk '{ p=$6; sub(/^\./, "", p); if (p == "/") p = "/."; print p }' \
    | sed 's#/$##' > "$ROOT/var/lib/dpkg/info/$base.list"
done
# Status entries must not reference packages we skipped as hard deps of what
# we kept; scanners don't care, but keep the file well-formed.
sed -i '/^$/N;/^\n$/D' "$ROOT/var/lib/dpkg/status"

log "merged-usr symlinks"
for d in bin sbin lib; do
  [ -e "$ROOT/$d" ] || ln -s "usr/$d" "$ROOT/$d"
done
if [ -d "$ROOT/usr/lib64" ] && [ ! -e "$ROOT/lib64" ]; then ln -s usr/lib64 "$ROOT/lib64"; fi

log "CA bundle (generated in the builder; ca-certificates' own postinst never runs here)"
mkdir -p "$ROOT/etc/ssl/certs"
cp /etc/ssl/certs/ca-certificates.crt "$ROOT/etc/ssl/certs/ca-certificates.crt"
# OpenSSL's compiled-in default paths (OPENSSLDIR=/usr/lib/ssl) normally come
# from the openssl CLI package, which we don't ship.
mkdir -p "$ROOT/usr/lib/ssl"
ln -sf /etc/ssl/certs "$ROOT/usr/lib/ssl/certs"
ln -sf /etc/ssl/certs/ca-certificates.crt "$ROOT/usr/lib/ssl/cert.pem"

log "dynamic linker cache"
printf 'include /etc/ld.so.conf.d/*.conf\n' > "$ROOT/etc/ld.so.conf"
ldconfig -r "$ROOT"

log "users, groups, name service"
cat > "$ROOT/etc/passwd" <<EOF
root:x:0:0:root:/root:/usr/sbin/nologin
nonroot:x:${NONROOT_UID}:${NONROOT_GID}:nonroot:/home/nonroot:/usr/sbin/nologin
EOF
cat > "$ROOT/etc/group" <<EOF
root:x:0:
nonroot:x:${NONROOT_GID}:
EOF
printf 'passwd: files\ngroup: files\nhosts: files dns\nnetworks: files\nprotocols: files\nservices: files\n' \
  > "$ROOT/etc/nsswitch.conf"
: > "$ROOT/etc/machine-id"
chmod 1777 "$ROOT/tmp"
chown "${NONROOT_UID}:${NONROOT_GID}" "$ROOT/home/nonroot"
chmod 0750 "$ROOT/home/nonroot"

log "pruning docs, man pages, locales (copyright files kept)"
find "$ROOT/usr/share/doc" -mindepth 2 ! -name copyright -delete 2>/dev/null || true
find "$ROOT/usr/share/doc" -mindepth 1 -type d -empty -delete 2>/dev/null || true
rm -rf "$ROOT/usr/share/man" "$ROOT/usr/share/info" "$ROOT/usr/share/lintian" \
       "$ROOT/usr/share/locale" "$ROOT/etc/update-motd.d" "$ROOT/etc/legal" \
       "$ROOT/etc/cron.daily" "$ROOT/usr/share/base-files/motd"

log "removing every executable outside the shared-library paths"
# The image must contain no programs: no shell, no utilities. base-files and
# tzdata ship a few helper scripts; libc6 ships ld.so (kept, it is the loader).
find "$ROOT/usr/bin" "$ROOT/usr/sbin" -mindepth 1 -delete 2>/dev/null || true
rm -rf "$ROOT/usr/libexec"

log "setuid/setgid and world-writable sweep"
find "$ROOT" -xdev \( -perm -4000 -o -perm -2000 \) -type f -exec chmod ug-s {} +
find "$ROOT" -xdev -type f -perm -0002 -exec chmod o-w {} +

log "verifying every shared library resolves inside the rootfs"
ld_so="$(find "$ROOT/usr/lib" "$ROOT/usr/lib64" -maxdepth 2 -name 'ld-linux*.so.*' 2>/dev/null | head -n1)"
[ -n "$ld_so" ] || { echo "no dynamic loader found" >&2; exit 1; }
ld_so="${ld_so#"$ROOT"}"
fail=0
for lib in libc.so.6 libgcc_s.so.1 libssl.so.3 libcrypto.so.3 libz.so.1 libzstd.so.1; do
  path="$(find "$ROOT/usr/lib" -name "$lib" | head -n1)"
  [ -n "$path" ] || { echo "MISSING $lib" >&2; fail=1; continue; }
  out="$(chroot "$ROOT" "$ld_so" --list "${path#"$ROOT"}" 2>&1)" || true
  if printf '%s' "$out" | grep -q 'not found'; then
    echo "UNRESOLVED in $lib:" >&2; printf '%s\n' "$out" >&2; fail=1
  else
    log "ok $lib"
  fi
done
[ "$fail" -eq 0 ]

log "package inventory:"
grep '^Package:' "$ROOT/var/lib/dpkg/status" | sed 's/^/  /'
cd / && rm -rf "$work"
