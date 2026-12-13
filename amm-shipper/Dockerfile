FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod .
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/amm-shipper ./

FROM alpine:3.21
RUN addgroup -S -g 1000 ammpot && adduser -S -D -H -u 1000 -G ammpot ammpot \
    && mkdir -p /var/lib/amm-shipper && chown -R 1000:1000 /var/lib/amm-shipper
COPY --from=builder /out/amm-shipper /usr/local/bin/amm-shipper
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/amm-shipper"]
