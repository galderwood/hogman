# syntax=docker/dockerfile:1
FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY registrar/build-tags.txt ./registrar/build-tags.txt
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY internal/ ./internal/
COPY registrar/ ./registrar/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    TS_TAGS="$(tr -d '\r\n' < registrar/build-tags.txt)" && \
    export GOFLAGS="-tags=$TS_TAGS -trimpath" HOGMAN_VERIFY_BUILD_TAGS=1 && \
    CGO_ENABLED=0 go vet ./internal/... ./registrar/... && \
    CGO_ENABLED=0 go test ./internal/... ./registrar/... && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /registrar ./registrar

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache ca-certificates
COPY --from=build /registrar /usr/local/bin/registrar
USER 65532:65532
ENTRYPOINT ["registrar"]
CMD ["serve"]
