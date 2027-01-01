# syntax=docker/dockerfile:1.7
FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cgc-control-plane ./cmd/control-plane

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/cgc-control-plane /usr/local/bin/cgc-control-plane
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/cgc-control-plane"]
