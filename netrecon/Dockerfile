# syntax=docker/dockerfile:1

# NetRecon container image: a static binary on distroless, running as an
# unprivileged user. TCP connect scanning needs no capabilities, so none are
# added.
#
#   docker build -t netrecon --build-arg VERSION=v1.0.0 .
#   docker run --rm -v "$PWD/scope.yaml:/scope.yaml:ro" netrecon \
#     scan --scope-file /scope.yaml --targets 192.0.2.10 --ports top100

# --- build ---------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src

# Dependencies first, so this layer is cached until go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/netrecon ./cmd/netrecon

# --- run -----------------------------------------------------------------
# static-debian13: no shell, no package manager, CA certificates included
# (TLS chain verification uses them). The nonroot tag runs as UID 65532.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/netrecon /usr/local/bin/netrecon
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/netrecon"]
CMD ["--help"]
