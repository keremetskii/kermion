FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kermion-egress-proxy .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/kermion-egress-proxy /usr/local/bin/kermion-egress-proxy
EXPOSE 8088
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/kermion-egress-proxy"]
