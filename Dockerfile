# syntax=docker/dockerfile:1

# Keep in sync with go.mod and .github/workflows/ci.yml.
ARG GO_VERSION=1.27

# Build on the builder's own platform and cross-compile (no CPU emulation).
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS build
ARG TARGETOS TARGETARCH
# Version shown by /healthz and the page, e.g. 2.3 (set by CI).
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ovh-dyndns ./cmd/ovh-dyndns

# Distroless: no shell, no package manager, CA certificates included (HTTPS to
# OVH and the IP sources), and a non-root user (65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ovh-dyndns /usr/local/bin/ovh-dyndns
ENV PORT=8080 DATA_DIR=/data
EXPOSE 8080
VOLUME ["/data"]
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/ovh-dyndns"]
