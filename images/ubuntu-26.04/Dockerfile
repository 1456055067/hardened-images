# syntax=docker/dockerfile:1.12
#
# Hardened Ubuntu 26.04 LTS (Resolute Raccoon) images.
#
# Targets:
#   base    - hardened, non-root, apt retained so it can be used as a FROM for
#             building application images.
#   runtime - everything in `base`, with the package manager removed. Intended
#             as the final stage of application images.
#   toolchain - `base` plus Rust (rustc, cargo), Go, gcc and OpenSSL headers,
#             all from the Ubuntu archive. For building Rust/Go apps.
#   minimal - distroless-style runtime for compiled Rust/Go apps: glibc,
#             libgcc_s, OpenSSL libraries, CA certs, tzdata. No shell, no
#             package manager, no other programs.
#   minimal-test - builds tiny Rust, Go and C/OpenSSL programs with
#             `toolchain` and runs them on `minimal`; building it is the test.
#
# The upstream image is pinned by digest. Dependabot bumps the digest; never
# replace it with a floating tag.
ARG UBUNTU_IMAGE=docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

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
FROM base AS toolchain
ARG NONROOT_UID=65532
ARG NONROOT_GID=65532
# hadolint ignore=DL3002
USER 0:0
COPY --chmod=0755 harden.sh /usr/local/sbin/harden.sh
RUN /usr/local/sbin/harden.sh toolchain && rm -f /usr/local/sbin/harden.sh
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
