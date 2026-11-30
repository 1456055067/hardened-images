---
icon: lucide/lock
---

# Hardening controls

Implemented in [`images/ubuntu-26.04/harden.sh`](https://github.com/1456055067/hardened-images/blob/main/images/ubuntu-26.04/harden.sh)
and verified by [`tests/test-image.sh`](https://github.com/1456055067/hardened-images/blob/main/tests/test-image.sh). References are to
the CIS Docker Benchmark (CIS-D) and the CIS Ubuntu Linux Benchmark (CIS-U), where
the control applies inside a container.

| Control | base | runtime | Reference | Tested |
|---|:-:|:-:|---|:-:|
| Base image pinned by digest | ✓ | ✓ | CIS-D 4.2 / SLSA | n/a (Dockerfile) |
| All available updates applied at build (`full-upgrade`) | ✓ | ✓ | CIS-D 4.7 | via CVE gate |
| Strict apt config: no recommends, no insecure repos, `Check-Valid-Until` | ✓ | – | CIS-U 1.2 | – |
| Unneeded packages purged (`procps`, `e2fsprogs`, …) | ✓ | ✓ | CIS-D 4.3 | via SBOM |
| Runs as non-root `nonroot` (65532:65532) by default | ✓ | ✓ | CIS-D 4.1 | ✓ |
| Root password locked, shell `nologin` | ✓ | ✓ | CIS-U 5.4 | ✓ |
| System accounts use `nologin` | ✓ | ✓ | CIS-U 5.4.2 | – |
| Upstream `ubuntu` (uid 1000) user removed | ✓ | ✓ | – | ✓ |
| setuid/setgid bits removed from every file | ✓ | ✓ | CIS-D 4.8 | ✓ |
| No world-writable files; world-writable dirs must be sticky | ✓ | ✓ | CIS-U 6.1 | ✓ |
| `/etc/shadow`, `/etc/gshadow` 0600 | ✓ | ✓ | CIS-U 6.1 | ✓ |
| `UMASK 027`, `PASS_MAX_DAYS 90`, yescrypt | ✓ | ✓ | CIS-U 5.4 | – |
| No cron, motd, legal banners, docs, man pages | ✓ | ✓ | CIS-D 4.3 | – |
| Unmanaged upstream binaries removed (Pebble: owned by no package, so apt can't patch it) | ✓ | ✓ | CIS-D 4.3 | ✓ |
| Empty `/etc/machine-id` | ✓ | ✓ | – | ✓ |
| No apt lists/caches/logs baked in | ✓ | ✓ | CIS-D 4.3 | ✓ |
| apt + dpkg binaries removed | – | ✓ | – | ✓ |
| `su`, `passwd`, `chsh`, `chfn`, `newgrp`, `gpasswd` removed | – | ✓ | CIS-D 5.25 | ✓ |
| Squashed to a single layer (deleted files not recoverable) | – | ✓ | – | ✓ |
| dpkg status DB retained so SBOM/scanners stay accurate | ✓ | ✓ | – | ✓ |

## Minimal image (`26.04-minimal`)

A distroless-style image for **compiled Rust and Go programs**. It is not
`runtime` with things removed; it is assembled from scratch by
[`build-minimal.sh`](https://github.com/1456055067/hardened-images/blob/main/images/ubuntu-26.04/build-minimal.sh),
which downloads an explicit allow-list of Ubuntu packages and extracts them
without running maintainer scripts:

| Package | Why it's there |
|---|---|
| `libc6` | glibc and the dynamic loader (Rust, cgo, C) |
| `libgcc-s1`, `gcc-*-base` | `libgcc_s` for Rust panic unwinding |
| `libssl3t64`, `zlib1g`, `libzstd1` | OpenSSL `libssl`/`libcrypto` and the compression libs they link |
| `ca-certificates` | the trust store (`/etc/ssl/certs/ca-certificates.crt`) |
| `tzdata`, `netbase` | `/usr/share/zoneinfo`, `/etc/services`, `/etc/protocols` |
| `base-files` | `/etc/os-release`, so scanners identify the distro |

Left out on purpose, although apt lists them as dependencies: the `openssl` CLI and
`openssl-provider-legacy` (only needed for the command-line tool or legacy ciphers),
`libc-gconv-modules-extra` (exotic character sets), `debconf`, `awk`, `libcrypt1`
(maintainer scripts only).

| Control | minimal | Tested |
|---|:-:|:-:|
| No shell, no programs in `/usr/bin` or `/usr/sbin` | ✓ | ✓ |
| No apt, no dpkg binaries (dpkg status + file lists kept for scanners) | ✓ | ✓ |
| Every shared library resolves inside the image (`ld.so --list` at build) | ✓ | build fails otherwise |
| Runs as `nonroot` (65532), single layer, no setuid, no world-writable files | ✓ | ✓ |
| Rust (dynamic, unwinding), Go (static and cgo) and C/OpenSSL programs run | ✓ | `minimal-test` build target |

## Toolchain image (`26.04-toolchain`)

`base` plus `rustc`, `cargo`, `gcc`, `libc6-dev`, `pkgconf` and
`libssl-dev` from the Ubuntu archive, so they're patched by the nightly rebuild
and appear in the SBOM. **Go comes from go.dev, not apt**: Ubuntu's `golang-go` trails
upstream patch releases (1.26.8 vs 1.26.11 when this image was added, with Critical
stdlib CVEs fixed in between), and every Go program embeds the stdlib it was built
with. The release is pinned by version and SHA-256 in the Dockerfile, verified by
BuildKit at download, and bumped by a weekly workflow that opens a PR. `build-essential` is avoided (it adds g++, make, dpkg-dev
and perl). `GOTOOLCHAIN=local` stops `go` from downloading a different toolchain.

## Runtime controls (consumer responsibility)

An image can't enforce these itself. Set them in your orchestrator:

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: ["ALL"] }
  seccompProfile: { type: RuntimeDefault }
```

## Building an app on top

Rust or Go, ending on the minimal image:

```dockerfile
FROM ghcr.io/1456055067/ubuntu-hardened:26.04-toolchain@sha256:... AS build
COPY --chown=65532:65532 . /home/nonroot/src
WORKDIR /home/nonroot/src
RUN cargo build --release --locked && cp target/release/app /tmp/app
# or: RUN CGO_ENABLED=0 go build -trimpath -o /tmp/app ./cmd/app

FROM ghcr.io/1456055067/ubuntu-hardened:26.04-minimal@sha256:...
COPY --from=build /tmp/app /usr/local/bin/app
ENTRYPOINT ["/usr/local/bin/app"]
```

Anything else, ending on the runtime image:

```dockerfile
FROM ghcr.io/1456055067/ubuntu-hardened:26.04@sha256:... AS build
USER 0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential
# ... build ...

FROM ghcr.io/1456055067/ubuntu-hardened:26.04-runtime@sha256:...
COPY --from=build --chown=65532:65532 /out/app /usr/local/bin/app
ENTRYPOINT ["/usr/local/bin/app"]
```
