# Local developer loop. CI (.github/workflows/build.yml) is the source of truth
# for published images; nothing here pushes or signs.
IMAGE      ?= local/ubuntu-hardened
CONTEXT    := images/ubuntu-26.04
PLATFORM   ?= linux/$(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
TARGETS    := base runtime toolchain minimal

.PHONY: all build test sbom scan lint verify docs docs-serve clean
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

# Docs site: scan the published images, render the scoreboard, build with Zensical.
PUBLISHED  ?= ghcr.io/1456055067/ubuntu-hardened
docs:
	mkdir -p out/scans
	for tag in 26.04 26.04-runtime 26.04-toolchain 26.04-minimal; do for arch in amd64 arm64; do \
	  grype -q registry:$(PUBLISHED):$$tag --platform linux/$$arch -c policy/grype.yaml --vex policy/vex.openvex.json -o json > out/scans/$${tag}__$${arch}__grype.json; \
	  trivy image -q --platform linux/$$arch --scanners vuln --vex policy/vex.openvex.json --ignore-policy policy/trivy-ignore.rego --format json $(PUBLISHED):$$tag > out/scans/$${tag}__$${arch}__trivy.json; \
	done; done
	curl -fsSL -o out/scans/history-prev.json https://1456055067.github.io/hardened-images/data/scoreboard-history.json || : > out/scans/history-prev.json
	python3 -I scripts/scoreboard.py --in out/scans --out docs/images.md --history-in out/scans/history-prev.json
	uvx --with-requirements requirements-docs.txt zensical build --clean

docs-serve:
	uvx --with-requirements requirements-docs.txt zensical serve

clean:
	rm -rf out
