# hardened-images

Hardened, signed, SBOM-attested **Ubuntu 26.04 LTS** container images, rebuilt
nightly and gated on CVE scans.

**Site and live vulnerability scoreboard: <https://1456055067.github.io/hardened-images/>**

| Image | Use it for |
|---|---|
| `ghcr.io/1456055067/ubuntu-hardened:26.04` | `FROM` for building app images (apt available, runs as non-root) |
| `ghcr.io/1456055067/ubuntu-hardened:26.04-runtime` | Final stage of app images: no apt/dpkg/su/passwd, single squashed layer |
| `ghcr.io/1456055067/ubuntu-hardened:26.04-toolchain` | Build stage for Rust/Go apps: rustc, cargo, gcc, OpenSSL headers from the Ubuntu archive; upstream Go, checksum-pinned |
| `ghcr.io/1456055067/ubuntu-hardened:26.04-minimal` | Final stage for compiled Rust/Go apps: glibc, libgcc_s, OpenSSL libs, CA certs, tzdata. No shell, no package manager, ~10 packages |

Also tagged `26.04-YYYYMMDD[-variant]` and `sha-<commit>[-variant]`. **Pin by digest in production.**
Platforms: `linux/amd64`, `linux/arm64`.

## Pipeline

```mermaid
flowchart TD
    trigger(["PR · push to main · nightly 04:17 UTC · manual"]) --> build

    subgraph buildstage["Build"]
        build["BuildKit build<br/>ubuntu:26.04 pinned by digest<br/>amd64 + arm64, SOURCE_DATE_EPOCH"]
        build --> push["Push <b>by digest only</b><br/>(no tags yet)"]
    end

    push --> test["Policy tests<br/>tests/test-image.sh"]
    test --> sbom["Syft SBOMs<br/>SPDX + CycloneDX"]

    subgraph gate["CVE gate: fixable HIGH / CRITICAL"]
        grype["Grype<br/>scans the SBOM"]
        trivy["Trivy<br/>scans the image"]
    end

    sbom --> grype
    sbom --> trivy
    grype -- SARIF --> cs[("Code Scanning<br/>Security tab")]
    trivy -- SARIF --> cs
    sbom -. reports .-> art[("Workflow artifacts<br/>SBOMs, SARIF, vulns-all.json")]

    grype --> pass{"Gate passed?"}
    trivy --> pass
    pass -- no --> stop(["Stop: nothing tagged,<br/>consumers keep last good image"])
    pass -- yes --> sign["cosign keyless sign<br/>GitHub OIDC → Fulcio → Rekor"]
    sign --> attest["Attest<br/>cosign: SPDX, CycloneDX, OpenVEX<br/>GitHub: SBOM + SLSA provenance"]
    attest --> verify["cosign verify"]
    verify --> tag(["Tag 26.04 · 26.04-YYYYMMDD · sha-…<br/>on ghcr.io"])

    tag -. every 6h .-> rescan["Rescan published tags<br/>fresh CVE data"]
    rescan -- new fixable CVE --> issue(["GitHub issue"])
    rescan -- SARIF --> cs

    classDef stopNode fill:#fde2e1,stroke:#c0392b,color:#7b241c
    classDef okNode fill:#e3f4e8,stroke:#2e8b57,color:#1d5e3a
    class stop stopNode
    class tag okNode
```

Pull requests run the build, tests, SBOM and gate for `linux/amd64` only, and never push, sign or tag.

## Scan results

| Where | What |
|---|---|
| [Images scoreboard](https://1456055067.github.io/hardened-images/images/) | Critical/High/Medium/Low counts per image, architecture and scanner, refreshed daily and after every publish |
| [Security → Code scanning](https://github.com/1456055067/hardened-images/security/code-scanning) | Grype and Trivy findings per image (`grype-base`, `trivy-runtime`, …), updated on every build and every 6-hour rescan, plus OpenSSF Scorecard results |
| [Actions](https://github.com/1456055067/hardened-images/actions/workflows/build.yml) → a run → **Artifacts** | `supply-chain-base` / `supply-chain-runtime`: `sbom.spdx.json`, `sbom.cdx.json`, `grype.sarif`, `trivy.sarif`, and `vulns-all.json` (every severity, including unfixed), kept 90 days |
| The image itself | Signed SPDX, CycloneDX and OpenVEX attestations (`cosign download attestation`), and GitHub attestations (`gh attestation verify`) |
| [Issues](https://github.com/1456055067/hardened-images/issues?q=label%3Asecurity) | Opened automatically when a rescan finds a new fixable HIGH/CRITICAL CVE |

## Hardening

See the [hardening page](https://1456055067.github.io/hardened-images/hardening/). In short: all updates applied, non-root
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
./scripts/verify.sh ghcr.io/1456055067/ubuntu-hardened:26.04 OWNER/hardened-images
```

Or manually:

```bash
cosign verify ghcr.io/1456055067/ubuntu-hardened:26.04 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/OWNER/hardened-images/.github/workflows/build.yml@refs/heads/main
```

```bash
gh attestation verify oci://ghcr.io/1456055067/ubuntu-hardened:26.04 --repo OWNER/hardened-images
```

```bash
cosign download attestation ghcr.io/1456055067/ubuntu-hardened:26.04 --predicate-type https://spdx.dev/Document | jq -r .payload | base64 -d | jq .predicate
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

## License

[Apache License 2.0](LICENSE). Ubuntu packages inside the images keep their own licenses, recorded per package in the SBOMs and in `/usr/share/doc/*/copyright`.
