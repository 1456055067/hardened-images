# Security policy

## Reporting a vulnerability

Report privately via **GitHub → Security → Report a vulnerability** (private
vulnerability reporting). Do not open public issues for security problems.
We aim to acknowledge within 2 business days.

## What we ship and how fast

| Severity (fixable in Ubuntu archive) | Target to published image |
|---|---|
| Critical | 24 hours (nightly rebuild picks it up automatically) |
| High | 72 hours |
| Medium / Low | next scheduled rebuild |

Published images are re-scanned every 6 hours; new fixable HIGH/CRITICAL CVEs
open an issue automatically.

## Verifying images

Every published digest is signed (Sigstore keyless) and carries SPDX and
CycloneDX SBOMs, an OpenVEX document and SLSA provenance. See
[README.md](README.md#verifying-an-image).
