#!/usr/bin/env bash
# Policy tests for a built image.
# Usage: test-image.sh <image-ref> <base|runtime|toolchain|minimal>
set -euo pipefail

IMAGE="${1:?image ref}"
TARGET="${2:?base|runtime|toolchain|minimal}"
fail=0

run()      { docker run --rm --network none --entrypoint /bin/sh "$IMAGE" -c "$1"; }
run_root() { docker run --rm --network none --user 0:0 --entrypoint /bin/sh "$IMAGE" -c "$1"; }

check() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then
    printf 'PASS  %s\n' "$name"
  else
    printf 'FAIL  %s\n' "$name"; fail=1
  fi
}

# --- minimal: no shell, so inspect the exported filesystem instead ---------
if [ "$TARGET" = "minimal" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cid="$(docker create "$IMAGE" /nonexistent)"
  docker export "$cid" > "$tmp/fs.tar"
  docker rm -f "$cid" > /dev/null
  tar -tvf "$tmp/fs.tar" > "$tmp/list"    # modes (column 1)
  tar -tf "$tmp/fs.tar" | sed 's#^\./##; s#/$##' > "$tmp/names"
  tar -xf "$tmp/fs.tar" -C "$tmp" etc/passwd var/lib/dpkg/status etc/ssl/certs/ca-certificates.crt

  has()   { grep -qx "$1" "$tmp/names"; }
  # Entries in a directory that aren't the directory itself.
  ls_in() { grep -E "^$1/." "$tmp/names" || true; }
  no_shell() { ! has usr/bin/sh && ! has usr/bin/bash && ! has usr/bin/dash; }

  check "default user is nonroot (65532)"    test "$(docker image inspect -f '{{.Config.User}}' "$IMAGE")" = "65532:65532"
  check "no shell (sh, bash, dash)"          no_shell
  check "no programs in /usr/bin, /usr/sbin" test -z "$(ls_in usr/bin; ls_in usr/sbin)"
  check "no apt or dpkg"                     test -z "$(grep -E '^(usr/)?s?bin/(apt|apt-get|dpkg|dpkg-deb)$' "$tmp/names")"
  check "no setuid/setgid files"             test -z "$(awk '$1 ~ /^-..[sS]|^-.....[sS]/' "$tmp/list")"
  check "no world-writable files"            test -z "$(awk '$1 ~ /^-.......w/' "$tmp/list")"
  check "nonroot user in /etc/passwd"        grep -q '^nonroot:x:65532:65532:' "$tmp/etc/passwd"
  check "CA bundle present"                  test -s "$tmp/etc/ssl/certs/ca-certificates.crt"
  check "dpkg status lists packages"         grep -q '^Package: libssl3t64$' "$tmp/var/lib/dpkg/status"
  pkgs="$(grep -c '^Package:' "$tmp/var/lib/dpkg/status")"
  echo "      minimal has ${pkgs} packages: $(grep '^Package:' "$tmp/var/lib/dpkg/status" | cut -d' ' -f2 | tr '\n' ' ')"
  check "at most 12 packages"                test "$pkgs" -le 12
  check "no OpenSSL CLI or legacy provider"  test -z "$(grep -E '^Package: (openssl|openssl-provider-legacy)$' "$tmp/var/lib/dpkg/status")"
  layers="$(docker history --no-trunc --format '{{.Size}}' "$IMAGE" | grep -cvE '^0B?$' || true)"
  check "single non-empty layer"             test "$layers" = "1"
  exit "$fail"
fi

check "default user is nonroot (65532)"     test "$(run 'id -u')" = "65532"
check "no setuid/setgid binaries"            test -z "$(run_root 'find / -xdev -type f -perm /6000 2>/dev/null')"
check "no world-writable files"              test -z "$(run_root 'find / -xdev -type f -perm -0002 2>/dev/null')"
check "root password locked"                 run_root 'grep -Eq "^root:[!*]" /etc/shadow'
check "root has nologin shell"               run_root 'grep -Eq "^root:.*:/usr/sbin/nologin$" /etc/passwd'
check "no 'ubuntu' login user"               run '! grep -q "^ubuntu:" /etc/passwd'
check "/etc/shadow not readable by nonroot"  run '! cat /etc/shadow'
check "machine-id is empty"                  run 'test ! -s /etc/machine-id'
check "no unmanaged pebble binary"           run '! test -e /usr/bin/pebble'
check "CA bundle present"                    run 'test -s /etc/ssl/certs/ca-certificates.crt'
check "dpkg database kept (for SBOM/scans)"  run 'test -s /var/lib/dpkg/status'
check "no apt lists/cache baked in"          run 'test -z "$(ls -A /var/lib/apt/lists 2>/dev/null | grep -v lock)"'

if [ "$TARGET" = "runtime" ]; then
  check "no apt/apt-get"                     run '! command -v apt-get && ! command -v apt'
  check "no dpkg binary"                     run '! command -v dpkg'
  check "no su/passwd"                       run '! command -v su && ! command -v passwd'
  # Count layers that actually contain data (metadata-only steps like WORKDIR
  # can add an empty layer, which is harmless).
  layers="$(docker history --no-trunc --format '{{.Size}}' "$IMAGE" | grep -cvE '^0B?$' || true)"
  echo "      runtime has ${layers} non-empty layer(s)"
  check "single non-empty layer"             test "$layers" = "1"
fi

if [ "$TARGET" = "toolchain" ]; then
  check "rustc + cargo"                      run 'rustc --version && cargo --version'
  check "go (GOTOOLCHAIN=local)"             run 'go version && test "$(go env GOTOOLCHAIN)" = local'
  check "gcc + OpenSSL headers via pkg-config" run 'gcc --version && pkg-config --exists openssl'
  check "compiles Rust offline"              run 'cd /tmp && printf "fn main(){println!(\"hi\")}" > a.rs && rustc --edition 2021 a.rs -o a && ./a'
  check "compiles Go offline"                run 'cd /tmp && printf "package main\nfunc main(){println(\"hi\")}\n" > a.go && GOCACHE=/tmp/gc go build -o g a.go && ./g'
fi

exit "$fail"
