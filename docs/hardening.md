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

```dockerfile
FROM ghcr.io/1456055067/ubuntu-hardened:26.04@sha256:... AS build
USER 0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential
# ... build ...

FROM ghcr.io/1456055067/ubuntu-hardened:26.04-runtime@sha256:...
COPY --from=build --chown=65532:65532 /out/app /usr/local/bin/app
ENTRYPOINT ["/usr/local/bin/app"]
```
