# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src

RUN apk add --no-cache ca-certificates

COPY go.mod ./
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/control-plane \
    ./cmd/control-plane

FROM alpine:3.21 AS runtime

RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 cgc \
    && adduser -S -D -H -u 10001 -G cgc cgc \
    && mkdir -p /var/lib/cgc/artifacts \
    && chown -R 10001:10001 /var/lib/cgc

COPY --from=builder /out/control-plane /usr/local/bin/control-plane

USER 10001:10001
WORKDIR /var/lib/cgc

EXPOSE 8080 8443

ENTRYPOINT ["/usr/local/bin/control-plane"]
