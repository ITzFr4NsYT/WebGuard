FROM golang:1.26.5-alpine@sha256:0178a641fbb4858c5f1b48e34bdaabe0350a330a1b1149aabd498d0699ff5fb2 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/webguard-api ./cmd/api
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/webguard-migrate ./cmd/migrate

FROM alpine:3.23@sha256:fd791d74b68913cbb027c6546007b3f0d3bc45125f797758156952bc2d6daf40

RUN apk add --no-cache ca-certificates \
    && addgroup -S webguard \
    && adduser -S -G webguard -H webguard
COPY --from=build /out/webguard-api /usr/local/bin/webguard-api
COPY --from=build /out/webguard-migrate /usr/local/bin/webguard-migrate

USER webguard
EXPOSE 8080
CMD ["/usr/local/bin/webguard-api"]
