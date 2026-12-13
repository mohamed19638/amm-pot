FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod .
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/amm-hmi ./

FROM alpine:3.21
RUN addgroup -S -g 1000 ammpot && adduser -S -D -H -u 1000 -G ammpot ammpot
COPY --from=builder /out/amm-hmi /usr/local/bin/amm-hmi
USER 1000:1000
EXPOSE 8080/tcp
ENTRYPOINT ["/usr/local/bin/amm-hmi"]
