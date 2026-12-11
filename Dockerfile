# Kensa as a container image, for CI systems other than GitHub Actions and
# for machines without Go:
#
#   docker run --rm -v "$PWD:/src" ghcr.io/an2743055-coder/kensa scan
#
# The image holds only the static kensa binary and CA certificates (for
# `scan -repo owner/name`). It is built for linux/amd64 and linux/arm64 by
# cross-compiling, so no emulation is needed.

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=v0.0.0-dev
WORKDIR /go/src/kensa
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/an2743055-coder/kensa/internal/report.Version=${VERSION}" \
      -o /kensa ./cmd/kensa

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /kensa /usr/local/bin/kensa
USER 65534:65534
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/kensa"]
CMD ["scan", "."]
