---
icon: lucide/house
---

# Hardened Ubuntu 26.04 images

Hardened, signed, SBOM-attested **Ubuntu 26.04 LTS** container images, rebuilt
nightly and gated on CVE scans.

| Image | Use it for |
|---|---|
| `ghcr.io/1456055067/ubuntu-hardened:26.04` | `FROM` for building app images (apt available, runs as non-root) |
| `ghcr.io/1456055067/ubuntu-hardened:26.04-runtime` | Final stage of app images: no apt/dpkg/su/passwd, single squashed layer |
| `ghcr.io/1456055067/ubuntu-hardened:26.04-toolchain` | Build stage for Rust/Go apps: rustc, cargo, gcc, OpenSSL headers from the Ubuntu archive; upstream Go, checksum-pinned |
| `ghcr.io/1456055067/ubuntu-hardened:26.04-minimal` | Final stage for compiled Rust/Go apps: glibc, libgcc_s, OpenSSL libs, CA certs, tzdata. No shell, no package manager, ~10 packages |

Also tagged `26.04-YYYYMMDD[-variant]` and `sha-<commit>[-variant]`. **Pin by digest in production.**
Platforms: `linux/amd64`, `linux/arm64`.

[See the vulnerability scoreboard](images.md){ .md-button .md-button--primary }
[Verify an image](verify.md){ .md-button }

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
