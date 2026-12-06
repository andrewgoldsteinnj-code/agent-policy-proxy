# One image with all four binaries. Lab use only: no secrets; keys are made at runtime.
# Build stage: the official Go image, pinned by tag (Dependabot keeps it current).
FROM golang:1.27.4 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go build -ldflags="-s -w" -o /out/ ./cmd/...

# Run stage: empty image, static binaries, no shell, no package manager.
FROM scratch
COPY --from=build /out/ /bin/
# Writable only for the audit log; everything else stays read-only at runtime.
COPY --from=build --chown=10001:10001 /tmp /audit
USER 10001:10001
