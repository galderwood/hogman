# syntax=docker/dockerfile:1
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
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

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates
COPY --from=build /registrar /usr/local/bin/registrar
USER 65532:65532
ENTRYPOINT ["registrar"]
CMD ["serve"]
