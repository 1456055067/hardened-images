# hardened-images

Hardened, signed, SBOM-attested **Ubuntu 26.04 LTS** container images, rebuilt
nightly and gated on CVE scans.

| Image | Use it for |
|---|---|
| `ghcr.io/OWNER/ubuntu-hardened:26.04` | `FROM` for building app images (apt available, runs as non-root) |
| `ghcr.io/OWNER/ubuntu-hardened:26.04-runtime` | Final stage of app images: no apt/dpkg/su/passwd, single squashed layer |

Also tagged `26.04-YYYYMMDD[-runtime]` and `sha-<commit>[-runtime]`. **Pin by digest in production.**
Platforms: `linux/amd64`, `linux/arm64`.

## Pipeline

```
 PR / push / nightly
        │
        ▼
 build (BuildKit, base image pinned by digest, SOURCE_DATE_EPOCH)
        │  push BY DIGEST ONLY (no tag yet)
        ▼
 policy tests ── tests/test-image.sh
        ▼
 SBOM ── Syft → SPDX + CycloneDX   (+ BuildKit per-platform SBOM in the index)
        ▼
 CVE gate ── Grype (on the SBOM) + Trivy (on the image), fixable HIGH/CRITICAL fail
        │     results → GitHub Code Scanning (SARIF)
        ▼
 sign ── cosign keyless (GitHub OIDC → Fulcio, logged in Rekor)
        ▼
 attest ── SPDX, CycloneDX, OpenVEX (cosign) · SBOM + SLSA provenance (GitHub)
        ▼
 tag ── only now do 26.04 / dated / sha tags move to the digest
```

A failed gate means **nothing is tagged**: consumers keep getting the last good image.
Published tags are rescanned every 6 hours ([rescan.yml](.github/workflows/rescan.yml)).

## Hardening

See [docs/HARDENING.md](docs/HARDENING.md). In short: all updates applied, non-root
UID 65532 by default, root locked with nologin, upstream `ubuntu` user removed, no
setuid/setgid binaries, no world-writable files, `umask 027`, no docs/man/cron/motd,
empty machine-id, strict apt config. The runtime variant also removes apt, the dpkg
binaries and privilege-escalation tools, and is squashed to one layer. The dpkg
database stays so scanners can still inventory the image.

## Supply-chain controls

| Risk | Control |
|---|---|
| Upstream base image swapped | `ubuntu:26.04` pinned by `sha256` digest; Dependabot proposes bumps as PRs that run the full gate |
| Compromised / retagged GitHub Action | Every action pinned to a full commit SHA; Dependabot with a 7-day cooldown; `zizmor` audits workflows |
| Over-privileged CI token | `permissions: {}` at workflow level, minimal per-job grants, `persist-credentials: false` |
| Runner tampering / exfiltration | `step-security/harden-runner` (start in `audit`, move to `block`) |
| Unknown contents | SPDX + CycloneDX SBOMs, signed and attached to the digest |
| Known vulnerabilities | Two independent scanners/DBs, publish gate, 6-hourly rescans, auto-filed issues |
| False-positive handling hidden from consumers | Suppressions recorded as OpenVEX, published as a signed attestation |
| Forged image | Sigstore keyless signature tied to this repo's workflow identity, plus SLSA provenance |
| Non-reproducible builds | `SOURCE_DATE_EPOCH` + `rewrite-timestamp`; optional `snapshot.ubuntu.com` pinning via `workflow_dispatch` |
| Repo posture drift | OpenSSF Scorecard weekly; CODEOWNERS on `policy/`, `images/`, `.github/` |

## Verifying an image

```bash
./scripts/verify.sh ghcr.io/OWNER/ubuntu-hardened:26.04 OWNER/hardened-images
```

Or manually:

```bash
cosign verify ghcr.io/OWNER/ubuntu-hardened:26.04 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/OWNER/hardened-images/.github/workflows/build.yml@refs/heads/main
```

```bash
gh attestation verify oci://ghcr.io/OWNER/ubuntu-hardened:26.04 --repo OWNER/hardened-images
```

```bash
cosign download attestation ghcr.io/OWNER/ubuntu-hardened:26.04 --predicate-type https://spdx.dev/Document | jq -r .payload | base64 -d | jq .predicate
```

For Kubernetes admission, enforce the same identity with Sigstore policy-controller or Kyverno `verifyImages`.

## Local development

Requires Docker with Buildx, plus syft, grype, trivy, hadolint, shellcheck, actionlint and zizmor.

```bash
make build test       # build both targets for your arch and run policy tests
```

```bash
make scan             # SBOM + Grype + Trivy with the same policy as CI
```

```bash
make lint
```

## Repository setup checklist

1. Replace `OWNER` in `README.md`, `.github/CODEOWNERS` and `policy/vex.openvex.json`.
2. Protect `main` with a ruleset: required PR review, Code Owner review, required checks (`build / base`, `build / runtime`, `lint`), signed commits, no force-push.
3. Turn on private vulnerability reporting, Dependabot alerts, and Code Scanning.
4. Settings → Actions → General: set workflow permissions to read-only, and require actions to be pinned to a full-length commit SHA.
5. After the first publish, make the GHCR package public (if intended) and link it to this repo.
6. Once a few runs are green, switch `harden-runner` to `egress-policy: block` with the observed allow-list.
