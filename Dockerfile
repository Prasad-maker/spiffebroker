# syntax=docker/dockerfile:1.7
#
# Multi-stage build producing minimal, rootless images:
#
#   docker build -t spiffebroker .                              # broker + sbctl (default target)
#   docker build --target devissuer -t spiffebroker-devissuer . # DEVELOPMENT-ONLY token issuer
#   docker build --target sbload -t spiffebroker-sbload .       # load generator
#
# Each image is distroless/static plus static binaries: no shell, no package
# manager, UID 65532. The broker image's arguments select the process:
#
#   docker run spiffebroker serve | migrate [up|down N|version|force V] | healthcheck [url] | version
#
# The development issuer mints tokens for any workload, so it never ships
# in the broker image.

ARG GO_VERSION=1.27.4

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine3.23 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    for cmd in spiffebroker sbctl devissuer; do \
      GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/$cmd ./cmd/$cmd || exit 1; \
    done && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /out/sbload ./loadtest/sbload

FROM gcr.io/distroless/static-debian13:nonroot AS devissuer
COPY --from=build /out/devissuer /usr/local/bin/
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["devissuer"]

FROM gcr.io/distroless/static-debian13:nonroot AS sbload
COPY --from=build /out/sbload /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["sbload"]

FROM gcr.io/distroless/static-debian13:nonroot AS runtime
ARG VERSION=dev
LABEL org.opencontainers.image.title="spiffebroker" \
      org.opencontainers.image.description="Short-lived workload identity and authorization broker (SPIFFE JWT/X.509-SVIDs, OIDC/STS token exchange)" \
      org.opencontainers.image.source="https://github.com/Prasad-maker/spiffebroker" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/spiffebroker /out/sbctl /usr/local/bin/
# Numeric, so Kubernetes can enforce runAsNonRoot without a runAsUser.
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["spiffebroker"]
CMD ["serve"]
