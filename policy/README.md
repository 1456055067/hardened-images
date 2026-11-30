# Vulnerability policy

| Gate | Tool | Rule |
|------|------|------|
| Block publish | Grype (scans the SBOM we attest) | any **fixable** HIGH/CRITICAL |
| Block publish | Trivy (scans the image) | any **fixable** HIGH/CRITICAL vulnerability or HIGH/CRITICAL secret |
| Report only | Trivy on CycloneDX SBOM | all severities, incl. unfixed → `vulns-all.json` artifact |

Both scanners use independent databases, so a CVE missed by one is usually caught by the other.

## Suppressing a finding

1. Prefer a **VEX statement** in [`vex.openvex.json`](vex.openvex.json). It is
   signed and attached to every image as an OpenVEX attestation, so consumers
   see the same justification we used. Both Grype and Trivy honour it.
   Use [`vexctl`](https://github.com/openvex/vexctl):

   ```bash
   vexctl add --in-place policy/vex.openvex.json \
     --product "pkg:oci/ubuntu-hardened" \
     --vuln CVE-2026-XXXXX --status not_affected \
     --justification vulnerable_code_not_in_execute_path
   ```

2. Only use [`grype.yaml`](grype.yaml) ignores for whole classes of noise
   (e.g. kernel headers). Each needs a `reason`.

3. A suppression needs a CODEOWNERS review (`policy/` is owned by the security team).

## Fix only in Ubuntu Pro / ESM

If a fix exists only in ESM, scanners may report it as fixable while the public
archive has no update, which blocks the nightly publish. Do **not** mark it
`not_affected` in VEX unless that is actually true. Either enable Ubuntu Pro in
the build (`pro attach` via a BuildKit secret), or add a time-boxed ignore in
`grype.yaml` / `.trivyignore` that links a tracking issue and an expiry date.
