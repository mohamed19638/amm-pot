FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod .
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/amm-edge ./

FROM alpine:3.21
RUN addgroup -S -g 1000 ammpot && adduser -S -D -H -u 1000 -G ammpot ammpot \
    && mkdir -p /var/log/ammpot \
    && chown -R 1000:1000 /var/log/ammpot
COPY --from=builder /out/amm-edge /usr/local/bin/amm-edge
USER 1000:1000
EXPOSE 502/tcp 102/tcp
ENTRYPOINT ["/usr/local/bin/amm-edge"]
