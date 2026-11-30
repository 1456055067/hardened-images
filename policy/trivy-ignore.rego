# Trivy ignore policy. Mirrors the package-level ignores in policy/grype.yaml so
# both scanners report the same thing. Keep the two files in sync.
package trivy

import rego.v1

default ignore := false

# Kernel CVEs: linux-libc-dev ships kernel *headers* only (pulled in by
# libc6-dev in the toolchain image). Containers run on the host kernel, so
# these are not exploitable through the image.
ignore if input.PkgName == "linux-libc-dev"
