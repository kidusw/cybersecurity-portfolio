# syntax=docker/dockerfile:1

# GitLeakGuard container image: a static binary plus git, running as an
# unprivileged user. Unlike the other tools' images this one is not
# distroless: --history and --staged run git, and file scans inside a
# repository ask git which files it tracks, so the image needs git.
#
#   docker build -t gitleakguard --build-arg VERSION=v1.0.0 .
#   docker run --rm -v "$PWD:/repo:ro" gitleakguard scan /repo
#   docker run --rm -v "$PWD:/repo:ro" gitleakguard scan --history /repo
#
# The repository can be mounted read-only: GitLeakGuard runs git without
# optional locks, so git never writes to it.

# --- build ---------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src

# Dependencies first, so this layer is cached until go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gitleakguard ./cmd/gitleakguard

# --- run -----------------------------------------------------------------
FROM alpine:3.25
RUN apk add --no-cache git \
 && adduser -D -u 65532 -h /home/nonroot nonroot
COPY --from=build /out/gitleakguard /usr/local/bin/gitleakguard
USER nonroot:nonroot
# A mounted repository belongs to the host's user, so git would refuse it
# as "dubious ownership". Inside this image that check protects nothing:
# GitLeakGuard already disables every way repository config can run a
# program (hooks, fsmonitor, diff drivers, textconv; docs/design.md).
RUN git config --global --add safe.directory '*'
WORKDIR /repo
ENTRYPOINT ["/usr/local/bin/gitleakguard"]
CMD ["--help"]
