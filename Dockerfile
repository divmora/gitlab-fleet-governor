# ==============================================================================
# Build Stage
# ==============================================================================
ARG GO_VERSION=1.27-alpine
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS builder

# Build arguments for build metadata injection
ARG VERSION=dev
ARG GIT_COMMIT=none
ARG BUILD_DATE=unknown
ARG RELEASE_SIG=none
ARG TARGETOS
ARG TARGETARCH

# Install build dependencies, CA certificates, and timezone data
RUN apk update && apk add --no-cache \
    git \
    ca-certificates \
    tzdata \
    make \
    && update-ca-certificates

# Create non-root system user and group (UID/GID 10001)
RUN addgroup -g 10001 -S appgroup && \
    adduser -u 10001 -S -G appgroup -h /home/appuser -s /sbin/nologin appuser

WORKDIR /src

# Leverage Docker layer caching for dependencies
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

# Copy source tree
COPY . .

# Compile static binary with optimizations and metadata injection
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
    -ldflags="-s -w \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.Version=${VERSION} \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.GitCommit=${GIT_COMMIT} \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.BuildDate=${BUILD_DATE} \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.ReleaseSignature=${RELEASE_SIG}" \
    -o /build/gitlab-fleet-governor ./cmd/gitlab-fleet-governor && \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
    -ldflags="-s -w \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.Version=${VERSION} \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.GitCommit=${GIT_COMMIT} \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.BuildDate=${BUILD_DATE} \
      -X github.com/divmora/gitlab-fleet-governor/pkg/version.ReleaseSignature=${RELEASE_SIG}" \
    -o /build/gitlab-fleet-governor-operator ./cmd/gitlab-fleet-governor-operator

# Persist release signature sidecar if RELEASE_SIG was supplied or release.sig exists in source
RUN if [ "${RELEASE_SIG}" != "none" ] && [ -n "${RELEASE_SIG}" ]; then \
        echo "${RELEASE_SIG}" > /build/release.sig; \
    elif [ -f "release.sig" ]; then \
        cp release.sig /build/release.sig; \
    else \
        touch /build/release.sig.none; \
    fi

# ==============================================================================
# Final Runtime Stage
# ==============================================================================
FROM alpine:3.25 AS final

# Install runtime dependencies (certificates, timezone data) and the Alpine
# security fixes published after the base image was built. VERSION changes on
# every build, so this layer never comes from the cache.
ARG VERSION=dev
RUN apk upgrade --no-cache && apk add --no-cache \
    ca-certificates \
    tzdata

# Copy user/group definitions
COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group

# Copy compiled binary and release signature sidecar
COPY --from=builder --chown=10001:10001 /build/gitlab-fleet-governor /usr/local/bin/gitlab-fleet-governor
# Kubernetes operator for GitLabFleetPolicy resources (used by the Helm chart).
COPY --from=builder --chown=10001:10001 /build/gitlab-fleet-governor-operator /usr/local/bin/gitlab-fleet-governor-operator
COPY --from=builder --chown=10001:10001 /build/release.sig* /app/
RUN rm -f /app/release.sig.none

# Create workspace and configuration directories with non-root ownership
RUN mkdir -p /home/appuser /app /config && \
    chown -R 10001:10001 /home/appuser /app /config

# OCI standard image annotations
LABEL org.opencontainers.image.title="gitlab-fleet-governor" \
      org.opencontainers.image.description="Declarative policy-as-code and governance automation engine for GitLab fleets" \
      org.opencontainers.image.url="https://github.com/divmora/gitlab-fleet-governor" \
      org.opencontainers.image.source="https://github.com/divmora/gitlab-fleet-governor" \
      org.opencontainers.image.vendor="divmora" \
      org.opencontainers.image.licenses="BSL-1.1"

ENV USER=appuser \
    HOME=/home/appuser \
    PATH="/usr/local/bin:${PATH}" \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

USER 10001:10001
WORKDIR /app

HEALTHCHECK NONE

ENTRYPOINT ["/usr/local/bin/gitlab-fleet-governor"]
CMD ["--help"]
