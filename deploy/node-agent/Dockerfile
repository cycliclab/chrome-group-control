# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src/services/node-agent

COPY services/node-agent/go.mod ./
RUN go mod download

COPY services/node-agent/ ./
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags="-s -w" -o /out/cgc-node-agent ./cmd/node-agent

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/cgc-node-agent /usr/local/bin/cgc-node-agent

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/cgc-node-agent"]
