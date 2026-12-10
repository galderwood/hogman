# syntax=docker/dockerfile:1
# Cross-compiles the hogman client CLI for every supported platform.
#   docker build -f core/join/Dockerfile --output type=local,dest=core/data/join-dl core
# File names match `uname -s`-`uname -m`, so a one-line shell command can
# fetch the right one.
FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS test
WORKDIR /src
COPY go.mod go.sum ./
COPY join/build-tags.txt ./join/build-tags.txt
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY internal/ ./internal/
COPY join/ ./join/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    TS_TAGS="$(tr -d '\r\n' < join/build-tags.txt)" && \
    export GOFLAGS="-tags=$TS_TAGS -trimpath" HOGMAN_VERIFY_BUILD_TAGS=1 && \
    CGO_ENABLED=0 go vet ./internal/... ./join/... && CGO_ENABLED=0 go test ./internal/... ./join/...

FROM test AS build
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    TS_TAGS="$(tr -d '\r\n' < join/build-tags.txt)" && \
    export GOFLAGS="-tags=$TS_TAGS -trimpath" && \
    mkdir /out && \
    for t in Darwin-arm64:darwin/arm64 Darwin-x86_64:darwin/amd64 \
             Linux-x86_64:linux/amd64 Linux-aarch64:linux/arm64 \
             windows-amd64.exe:windows/amd64 windows-arm64.exe:windows/arm64; do \
      name=${t%%:*}; plat=${t#*:}; \
      GOOS=${plat%/*} GOARCH=${plat#*/} CGO_ENABLED=0 \
        go build -ldflags="-s -w -X main.version=$VERSION" -o /out/hogman-$name ./join || exit 1; \
    done && cd /out && sha256sum hogman-* > SHA256SUMS

FROM scratch AS dist
COPY --from=build /out/ /
