#!/bin/sh
# Hardening script for Ubuntu 26.04 container images.
# Usage: harden.sh base|runtime
#
# Controls are loosely mapped to the CIS Docker / CIS Ubuntu benchmarks and
# DISA STIG items that make sense inside a container. See docs/hardening.md.
set -eu

STAGE="${1:?usage: harden.sh base|runtime}"
NONROOT_UID="${NONROOT_UID:-65532}"
NONROOT_GID="${NONROOT_GID:-65532}"
export DEBIAN_FRONTEND=noninteractive

log() { printf '[harden:%s] %s\n' "$STAGE" "$*"; }

# Packages that are present in the upstream image but not needed in a
# container. Only removed if installed; Essential packages are never touched.
REMOVE_PKGS="
  e2fsprogs
  libss2
  logsave
  ncurses-bin
  procps
  sensible-utils
"

strip_suid_sgid() {
  log "removing setuid/setgid bits"
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -print \
       -exec chmod ug-s {} + 2>/dev/null || true
}

fix_world_writable() {
  log "removing world-writable bits (except sticky dirs)"
  find / -xdev -type f -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
  find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod o-w {} + 2>/dev/null || true
}

clean_caches() {
  log "cleaning caches and logs"
  apt-get clean 2>/dev/null || true
  rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/cache/debconf/*-old \
         /var/log/* /tmp/* /var/tmp/* /root/.cache \
         /usr/share/doc/*/changelog* /usr/share/man/* /usr/share/info/* \
         /usr/share/lintian /usr/share/linda
  # Every container must get a unique machine-id at runtime.
  : > /etc/machine-id
  rm -f /var/lib/dbus/machine-id
}

if [ "$STAGE" = "base" ]; then
  if [ -n "${UBUNTU_SNAPSHOT:-}" ]; then
    log "using snapshot.ubuntu.com @ ${UBUNTU_SNAPSHOT}"
    APT_SNAPSHOT="--snapshot ${UBUNTU_SNAPSHOT}"
  else
    APT_SNAPSHOT=""
  fi

  log "applying all available updates"
  # shellcheck disable=SC2086
  apt-get update $APT_SNAPSHOT
  apt-get -y full-upgrade
  apt-get -y install ca-certificates

  # Purge in ONE transaction: these depend on each other (e2fsprogs PreDepends
  # libss2, Depends logsave), so removing them one at a time cannot succeed.
  # Some are marked Protected, hence --allow-remove-essential; the list is
  # explicit and reviewed, and a failure here fails the build.
  to_purge=""
  for p in $REMOVE_PKGS; do
    if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'ok installed'; then
      to_purge="$to_purge $p"
    fi
  done
  if [ -n "$to_purge" ]; then
    log "purging:$to_purge"
    # shellcheck disable=SC2086
    apt-get -y --allow-remove-essential purge $to_purge
  fi
  apt-get -y autoremove --purge

  log "locking down accounts"
  # Lock root's password and give it no interactive shell.
  passwd -l root >/dev/null
  usermod -s /usr/sbin/nologin root
  # System accounts never need a shell.
  awk -F: '$3 > 0 && $3 < 1000 {print $1}' /etc/passwd | while read -r u; do
    usermod -s /usr/sbin/nologin "$u" 2>/dev/null || true
  done
  # Upstream ships an `ubuntu` (uid 1000) login user; drop it.
  if id ubuntu >/dev/null 2>&1; then userdel -r ubuntu 2>/dev/null || userdel ubuntu; fi

  groupadd --system --gid "$NONROOT_GID" nonroot
  useradd --system --uid "$NONROOT_UID" --gid "$NONROOT_GID" \
          --home-dir /home/nonroot --create-home \
          --shell /usr/sbin/nologin nonroot
  chmod 0750 /home/nonroot

  log "tightening login.defs and umask"
  sed -i \
    -e 's/^UMASK.*/UMASK\t\t027/' \
    -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' \
    -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t1/' \
    -e 's/^ENCRYPT_METHOD.*/ENCRYPT_METHOD\tYESCRYPT/' \
    /etc/login.defs
  printf 'umask 027\n' > /etc/profile.d/00-umask.sh

  # Upstream ubuntu:26.04 ships Canonical's Pebble service manager as a loose
  # binary that no dpkg package owns, so apt can never patch it (it is how
  # GO-2026-6859 in the Go stdlib reached this image). A base image needs no
  # service manager.
  log "removing unmanaged pebble binary"
  rm -rf /usr/bin/pebble /var/lib/pebble /etc/pebble /root/.pebble

  log "removing interactive-login cruft"
  rm -rf /etc/update-motd.d /etc/motd /etc/legal \
         /etc/cron.* /etc/crontab /var/spool/cron
  chmod 0600 /etc/shadow /etc/gshadow 2>/dev/null || true
  chmod 0644 /etc/passwd /etc/group

  strip_suid_sgid
  fix_world_writable
  clean_caches
fi

if [ "$STAGE" = "runtime" ]; then
  log "removing package manager front-ends"
  # apt is Protected on 26.04, so removal must be explicitly allowed.
  apt-get -y --allow-remove-essential purge apt
  # dpkg itself is Essential; remove its binaries but KEEP /var/lib/dpkg/status
  # so SBOM generators and CVE scanners can still inventory the image.
  rm -f /usr/bin/dpkg /usr/bin/dpkg-* /usr/sbin/dpkg-* \
        /usr/bin/update-alternatives /usr/bin/debconf* /usr/sbin/*-debconf
  rm -rf /var/lib/dpkg/info/*.postinst /var/lib/dpkg/info/*.preinst \
         /var/lib/dpkg/info/*.prerm /var/lib/dpkg/info/*.postrm \
         /etc/apt /var/lib/apt /var/cache/apt /var/log/apt
  # No privilege-escalation helpers in the runtime image.
  rm -f /usr/bin/su /bin/su /usr/bin/chsh /usr/bin/chfn /usr/bin/newgrp \
        /usr/bin/gpasswd /usr/bin/passwd /usr/sbin/unix_chkpwd
  strip_suid_sgid
  fix_world_writable
  rm -rf /tmp/* /var/tmp/* /var/log/*
fi

if [ "$STAGE" = "toolchain" ]; then
  # From the Ubuntu archive, so apt patches them nightly and the SBOM/scanners
  # see them as dpkg packages. Go is NOT installed from apt: the Dockerfile adds
  # the checksum-pinned upstream release. build-essential is avoided on
  # purpose: it drags in g++, make, dpkg-dev and perl, which Rust/Go don't need.
  log "installing Rust, gcc, OpenSSL headers"
  apt-get update
  apt-get -y install --no-install-recommends \
    ca-certificates gcc libc6-dev pkgconf libssl-dev rustc cargo
  strip_suid_sgid
  fix_world_writable
  clean_caches
fi

log "done"
