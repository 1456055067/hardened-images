# Local developer loop. CI (.github/workflows/build.yml) is the source of truth
# for published images; nothing here pushes or signs.
IMAGE      ?= local/ubuntu-hardened
CONTEXT    := images/ubuntu-26.04
PLATFORM   ?= linux/$(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
TARGETS    := base runtime

.PHONY: all build test sbom scan lint verify clean
all: build test sbom scan

build: $(addprefix build-,$(TARGETS))
build-%:
	docker buildx build --platform $(PLATFORM) --target $* --load -t $(IMAGE):$* $(CONTEXT)

test: $(addprefix test-,$(TARGETS))
test-%: build-%
	./tests/test-image.sh $(IMAGE):$* $*

sbom: $(addprefix sbom-,$(TARGETS))
sbom-%:
	mkdir -p out
	syft $(IMAGE):$* -o spdx-json=out/$*.spdx.json -o cyclonedx-json=out/$*.cdx.json

scan: $(addprefix scan-,$(TARGETS))
scan-%: sbom-%
	grype sbom:out/$*.spdx.json -c policy/grype.yaml --vex policy/vex.openvex.json --only-fixed --fail-on high
	trivy image --config policy/trivy.yaml --exit-code 1 $(IMAGE):$*

lint:
	hadolint -c .hadolint.yaml $(CONTEXT)/Dockerfile
	shellcheck --severity=warning $(CONTEXT)/harden.sh scripts/*.sh tests/*.sh
	actionlint
	zizmor --persona pedantic --min-severity medium .github/workflows

verify:
	@test -n "$(REF)" || (echo "usage: make verify REF=ghcr.io/OWNER/ubuntu-hardened:26.04" && exit 1)
	./scripts/verify.sh $(REF)

clean:
	rm -rf out
