FROM golang:1.26.5-alpine@sha256:0178a641fbb4858c5f1b48e34bdaabe0350a330a1b1149aabd498d0699ff5fb2 AS build

WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/webguard-demo-target .

FROM alpine:3.23@sha256:fd791d74b68913cbb027c6546007b3f0d3bc45125f797758156952bc2d6daf40

RUN addgroup -S webguard-demo \
    && adduser -S -G webguard-demo -H webguard-demo \
    && mkdir -p /certs \
    && chown webguard-demo:webguard-demo /certs
COPY --from=build /out/webguard-demo-target /usr/local/bin/webguard-demo-target

USER webguard-demo
EXPOSE 8080 8443
CMD ["/usr/local/bin/webguard-demo-target"]
