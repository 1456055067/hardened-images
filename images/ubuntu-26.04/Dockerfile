# syntax=docker/dockerfile:1.12
#
# Hardened Ubuntu 26.04 LTS (Resolute Raccoon) images.
#
# Targets:
#   base    - hardened, non-root, apt retained so it can be used as a FROM for
#             building application images.
#   runtime - everything in `base`, with the package manager removed. Intended
#             as the final stage of application images.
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
