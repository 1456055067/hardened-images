---
icon: lucide/badge-check
---

# Verify an image

Every published digest is signed with Sigstore (keyless, tied to this repository's
`build.yml` workflow on `main`) and carries:

| Attestation | Type | Check with |
|---|---|---|
| SPDX SBOM | `spdxjson` | `cosign verify-attestation --type spdxjson` |
| CycloneDX SBOM | `cyclonedx` | `cosign verify-attestation --type cyclonedx` |
| OpenVEX | `openvex` | `cosign verify-attestation --type openvex` |
| SBOM + SLSA build provenance | GitHub attestation | `gh attestation verify` |

```bash
./scripts/verify.sh ghcr.io/1456055067/ubuntu-hardened:26.04 1456055067/hardened-images
```

Or manually:

```bash
cosign verify ghcr.io/1456055067/ubuntu-hardened:26.04 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/1456055067/hardened-images/.github/workflows/build.yml@refs/heads/main
```

```bash
gh attestation verify oci://ghcr.io/1456055067/ubuntu-hardened:26.04 --repo 1456055067/hardened-images
```

```bash
cosign download attestation ghcr.io/1456055067/ubuntu-hardened:26.04 --predicate-type https://spdx.dev/Document | jq -r .payload | base64 -d | jq .predicate
```

For Kubernetes admission, enforce the same identity with Sigstore policy-controller or Kyverno `verifyImages`.

!!! tip "Pin by digest"
    Tags move nightly. Verify a digest once, then pin `image@sha256:…` in your Dockerfiles and manifests.
