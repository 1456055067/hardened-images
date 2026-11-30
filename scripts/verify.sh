#!/usr/bin/env bash
# Consumer-side verification of a published image.
# Usage: scripts/verify.sh ghcr.io/OWNER/ubuntu-hardened:26.04 [OWNER/REPO]
#
# Checks: Sigstore signature from this repo's build workflow on main, SBOM +
# VEX attestations, and GitHub SLSA provenance. Requires cosign and gh.
set -euo pipefail

IMAGE="${1:?image ref}"
REPO="${2:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
ISSUER="https://token.actions.githubusercontent.com"
IDENTITY="https://github.com/${REPO}/.github/workflows/build.yml@refs/heads/main"

# Resolve tag -> digest once so every check is against the same artifact.
if [[ "$IMAGE" != *@sha256:* ]]; then
  DIGEST_REF="${IMAGE%:*}@$(crane digest "$IMAGE" 2>/dev/null || docker buildx imagetools inspect "$IMAGE" --format '{{json .Manifest.Digest}}' | tr -d '"')"
else
  DIGEST_REF="$IMAGE"
fi
echo "Verifying ${DIGEST_REF}"

echo "--> signature"
cosign verify "$DIGEST_REF" \
  --certificate-oidc-issuer "$ISSUER" --certificate-identity "$IDENTITY" > /dev/null

for t in spdxjson cyclonedx openvex; do
  echo "--> ${t} attestation"
  cosign verify-attestation "$DIGEST_REF" --type "$t" \
    --certificate-oidc-issuer "$ISSUER" --certificate-identity "$IDENTITY" > /dev/null
done

if [ "$(gh api "repos/${REPO}" --jq .private 2>/dev/null)" = "true" ]; then
  echo "--> SLSA provenance: skipped (GitHub attestations need a public or org-owned repo;"
  echo "    BuildKit provenance is in the image index and covered by the cosign signature)"
else
  echo "--> SLSA provenance (GitHub attestation)"
  gh attestation verify "oci://${DIGEST_REF}" --repo "$REPO" \
    --signer-workflow "${REPO}/.github/workflows/build.yml" > /dev/null
fi

echo "OK: ${DIGEST_REF} is signed, attested and built by ${REPO}"
