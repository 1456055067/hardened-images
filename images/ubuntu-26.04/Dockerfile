# syntax=docker/dockerfile:1.12
#
# Hardened Ubuntu 26.04 LTS (Resolute Raccoon) images.
#
# Targets:
#   base    - hardened, non-root, apt retained so it can be used as a FROM for
#             building application images.
#   runtime - everything in `base`, with the package manager removed. Intended
#             as the final stage of application images.
#   toolchain - `base` plus Rust (rustc, cargo), gcc and OpenSSL headers from
#             the Ubuntu archive, and upstream Go (checksum-pinned).
#   minimal - distroless-style runtime for compiled Rust/Go apps: glibc,
#             libgcc_s, OpenSSL libraries, CA certs, tzdata. No shell, no
#             package manager, no other programs.
#   minimal-test - builds tiny Rust, Go and C/OpenSSL programs with
#             `toolchain` and runs them on `minimal`; building it is the test.
#
# The upstream image is pinned by digest. Dependabot bumps the digest; never
# replace it with a floating tag.
ARG UBUNTU_IMAGE=docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

# Upstream Go, pinned by version and SHA-256 (from https://go.dev/dl/?mode=json).
# Ubuntu's golang-go lags upstream patch releases, and Go programs embed the
# stdlib version they were built with, so a stale toolchain taints every app.
# .github/workflows/go-update.yml bumps these three values weekly.
ARG GO_VERSION=1.26.11
ARG GO_SHA256_AMD64=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec
ARG GO_SHA256_ARM64=6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e

# ---------------------------------------------------------------------------
FROM ${UBUNTU_IMAGE} AS base

# Optional: an Ubuntu snapshot timestamp (e.g. 20261129T000000Z) for bit-for-bit
# reproducible package selection via snapshot.ubuntu.com. Empty = latest
# archive, which is what the nightly security rebuild uses.
ARG UBUNTU_SNAPSHOT=""
ARG NONROOT_UID=65532
ARG NONROOT_GID=65532

LABEL org.opencontainers.image.title="ubuntu-hardened" \
      org.opencontainers.image.description="Hardened Ubuntu 26.04 LTS base image" \
      org.opencontainers.image.base.name="docker.io/library/ubuntu:26.04" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY rootfs/ /
COPY --chmod=0755 harden.sh /usr/local/sbin/harden.sh

RUN \
    UBUNTU_SNAPSHOT="${UBUNTU_SNAPSHOT}" \
    NONROOT_UID="${NONROOT_UID}" \
    NONROOT_GID="${NONROOT_GID}" \
    /usr/local/sbin/harden.sh base \
 && rm -f /usr/local/sbin/harden.sh

ENV LANG=C.UTF-8 \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

USER ${NONROOT_UID}:${NONROOT_GID}
WORKDIR /home/nonroot
CMD ["/bin/bash"]

# ---------------------------------------------------------------------------
FROM base AS runtime-build
# Intermediate stage only; the final runtime stage drops back to nonroot.
# hadolint ignore=DL3002
USER 0:0
COPY --chmod=0755 harden.sh /usr/local/sbin/harden.sh
RUN /usr/local/sbin/harden.sh runtime && rm -f /usr/local/sbin/harden.sh

# Squash to a single layer so files removed during hardening are not
# recoverable from lower layers.
FROM scratch AS runtime
ARG NONROOT_UID=65532
ARG NONROOT_GID=65532
# Copying the whole rootfs is the point: it squashes the image to one layer.
# hadolint ignore=DL3067
COPY --from=runtime-build / /
LABEL org.opencontainers.image.title="ubuntu-hardened-runtime" \
      org.opencontainers.image.description="Hardened Ubuntu 26.04 LTS runtime image (no package manager)" \
      org.opencontainers.image.base.name="docker.io/library/ubuntu:26.04" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV LANG=C.UTF-8 \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
USER ${NONROOT_UID}:${NONROOT_GID}
WORKDIR /home/nonroot
CMD ["/bin/sh"]

# ---------------------------------------------------------------------------
FROM scratch AS go-amd64
ARG GO_VERSION
ARG GO_SHA256_AMD64
ADD --checksum=sha256:${GO_SHA256_AMD64} https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz /go.tar.gz

FROM scratch AS go-arm64
ARG GO_VERSION
ARG GO_SHA256_ARM64
ADD --checksum=sha256:${GO_SHA256_ARM64} https://go.dev/dl/go${GO_VERSION}.linux-arm64.tar.gz /go.tar.gz

# hadolint ignore=DL3006
FROM go-${TARGETARCH} AS go-dist

# ---------------------------------------------------------------------------
FROM base AS toolchain
ARG NONROOT_UID=65532
ARG NONROOT_GID=65532
# hadolint ignore=DL3002
USER 0:0
COPY --chmod=0755 harden.sh /usr/local/sbin/harden.sh
RUN /usr/local/sbin/harden.sh toolchain && rm -f /usr/local/sbin/harden.sh
COPY --from=go-dist /go.tar.gz /tmp/go.tar.gz
RUN tar -C /usr/local -xzf /tmp/go.tar.gz \
 && rm /tmp/go.tar.gz \
 && ln -s /usr/local/go/bin/go /usr/local/bin/go \
 && ln -s /usr/local/go/bin/gofmt /usr/local/bin/gofmt \
 && /usr/local/go/bin/go version
LABEL org.opencontainers.image.title="ubuntu-hardened-toolchain" \
      org.opencontainers.image.description="Hardened Ubuntu 26.04 LTS build image: Rust, Go, gcc, OpenSSL headers" \
      org.opencontainers.image.base.name="docker.io/library/ubuntu:26.04" \
      org.opencontainers.image.licenses="Apache-2.0"
# GOTOOLCHAIN=local: never let `go` download a different toolchain from the
# internet; the toolchain is what apt installed and what the SBOM records.
ENV CARGO_HOME=/home/nonroot/.cargo \
    GOPATH=/home/nonroot/go \
    GOTOOLCHAIN=local \
    PATH=/home/nonroot/.cargo/bin:/home/nonroot/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
USER ${NONROOT_UID}:${NONROOT_GID}
WORKDIR /home/nonroot
CMD ["/bin/bash"]

# ---------------------------------------------------------------------------
FROM base AS minimal-build
ARG NONROOT_UID=65532
ARG NONROOT_GID=65532
# hadolint ignore=DL3002
USER 0:0
COPY --chmod=0755 build-minimal.sh /usr/local/sbin/build-minimal.sh
RUN NONROOT_UID="${NONROOT_UID}" NONROOT_GID="${NONROOT_GID}" ROOT=/rootfs \
    /usr/local/sbin/build-minimal.sh

FROM scratch AS minimal
ARG NONROOT_UID=65532
ARG NONROOT_GID=65532
COPY --from=minimal-build /rootfs/ /
LABEL org.opencontainers.image.title="ubuntu-hardened-minimal" \
      org.opencontainers.image.description="Distroless-style Ubuntu 26.04 LTS runtime for compiled Rust/Go apps (glibc, libgcc_s, OpenSSL libs, CA certs, tzdata)" \
      org.opencontainers.image.base.name="docker.io/library/ubuntu:26.04" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PATH=/usr/local/bin:/usr/bin
USER ${NONROOT_UID}:${NONROOT_GID}
WORKDIR /home/nonroot

# ---------------------------------------------------------------------------
# Smoke test: compile with `toolchain`, run on `minimal` (exec-form RUN needs
# no shell). Building this target is the test; it is never published.
FROM toolchain AS minimal-test-build
COPY --chown=65532:65532 tests/ /home/nonroot/src/
# pkg-config output must word-split into separate flags.
# hadolint ignore=SC2046
RUN mkdir -p /tmp/out \
 && rustc --edition 2021 -O -o /tmp/out/check-rust src/check.rs \
 && CGO_ENABLED=0 GOCACHE=/tmp/gocache go build -trimpath -o /tmp/out/check-go src/check.go \
 && CGO_ENABLED=1 GOCACHE=/tmp/gocache go build -trimpath -o /tmp/out/check-go-cgo src/check.go \
 && gcc -O2 -Wall -Werror -o /tmp/out/check-openssl src/check_openssl.c $(pkg-config --cflags --libs openssl)

FROM minimal AS minimal-test
COPY --from=minimal-test-build /tmp/out/ /usr/local/bin/
RUN ["/usr/local/bin/check-rust"]
RUN ["/usr/local/bin/check-go"]
RUN ["/usr/local/bin/check-go-cgo"]
RUN ["/usr/local/bin/check-openssl"]
