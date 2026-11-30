#!/usr/bin/env bash
# Policy tests for a built image. Usage: test-image.sh <image-ref> <base|runtime>
set -euo pipefail

IMAGE="${1:?image ref}"
TARGET="${2:?base|runtime}"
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

exit "$fail"
