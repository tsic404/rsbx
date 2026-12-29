# syntax=docker/dockerfile:1

# ---- build ----------------------------------------------------------------
FROM golang:1.24-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=dev
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/rsbx ./cmd/rsbx \
 && go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/rsbxd ./cmd/rsbxd \
 && go build -trimpath -ldflags="-s -w" -o /out/rsbx-stub ./cmd/rsbx-stub \
 && go build -trimpath -ldflags="-s -w" -o /out/rsbx-tramp ./cmd/rsbx-tramp \
 && go build -trimpath -ldflags="-s -w" -o /out/rsbx-guard ./cmd/rsbx-guard

# ---- test hooks ------------------------------------------------------------
# The dynamic-refresh negative control needs one binary with the hook
# compiled in. It lives in its own stage and is never copied into the runtime
# image, so a shipped client cannot be told to skip a path's ownership.
FROM build AS testhooks
RUN go build -tags rsbx_test_hooks -trimpath -ldflags="-s -w" -o /out/rsbx-testhooks ./cmd/rsbx

# ---- test ----------------------------------------------------------------
# The filesystem tests mount a real FUSE filesystem, so they need the fuse
# helper at run time. Keeping this stage separate means the runtime image does
# not carry a Go toolchain.
FROM build AS test
RUN apk add --no-cache fuse3
ENTRYPOINT ["go"]
CMD ["test", "./..."]

# ---- musl runtime ----------------------------------------------------------
# Frozen Agent CLI artifacts are musl-linked: omp 19.4.0's ELF names
# /lib/ld-musl-x86_64.so.1 as its program interpreter and links libstdc++.so.6
# plus libc.musl-x86_64.so.1. The carrier's own glibc answers neither, so a Job
# that verifies the download and then starts the artifact dies at the loader
# and never registers. Take the runtime from the distribution that built those
# artifacts and put it where the musl loader looks (/lib and /usr/lib), beside
# glibc's multiarch pair rather than inside it.
FROM alpine:3.22 AS musl-runtime
RUN apk add --no-cache libstdc++ libgcc

# ---- runtime --------------------------------------------------------------
# A client needs fuse3 (the mount) and the agent toolchain the configuration
# allows to run locally. There is no bwrap: the client mounts its own
# namespaces, and the daemon runs on its native host with no jail at all.
FROM debian:stable-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      fuse3 ca-certificates \
      coreutils findutils grep sed gawk tar diffutils \
 && rm -rf /var/lib/apt/lists/*

# The carrier keeps the runtime the frozen Agent CLI artifacts link; a Job that
# ships only Debian's glibc pair cannot start them.
COPY --from=musl-runtime /lib/ld-musl-x86_64.so.1 /lib/ld-musl-x86_64.so.1
COPY --from=musl-runtime /usr/lib/libstdc++.so.6 /usr/lib/libstdc++.so.6
COPY --from=musl-runtime /usr/lib/libgcc_s.so.1 /usr/lib/libgcc_s.so.1
# The soname libstdc++ resolves through, shipped by musl as a link to the
# loader itself.
RUN ln -s /lib/ld-musl-x86_64.so.1 /lib/libc.musl-x86_64.so.1

COPY --from=build /out/ /usr/local/bin/
COPY config.example.toml /etc/rsbx/config.toml

# The client looks for the trampoline and the guard next to itself.
ENV PATH=/usr/local/bin:$PATH

RUN useradd --create-home --uid 1000 --shell /bin/bash rsbx
# fusermount3 aborts when it cannot read /etc/mtab; force the link so the
# unprivileged user can mount without depending on the base image's contents.
RUN ln -sf /proc/mounts /etc/mtab
USER rsbx
WORKDIR /home/rsbx

# Both ends ship in one image. The default action is the client, which needs
# /dev/fuse and an unprivileged user namespace:
#
#   docker run --rm -it --privileged -v /dev/fuse \
#     -v /srv/tree:/work -v ~/.codex:/home/rsbx/.codex rsbx
#
# To serve a remote tree instead, override the entry point. The daemon runs
# directly on the container's own filesystem — that IS the remote tree — so
# the project is simply mounted in and served as it is:
#
#   docker run --rm --entrypoint rsbxd -v /srv/tree:/work rsbx \
#     -socket /run/rsbx/daemon.sock
ENTRYPOINT ["rsbx"]
CMD ["-config", "/etc/rsbx/config.toml"]
