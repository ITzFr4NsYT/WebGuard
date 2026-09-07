FROM node:24-alpine AS frontend-build

WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM golang:1.26.5-alpine AS backend-build

WORKDIR /src/backend
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/webguard-api ./cmd/api
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/webguard-migrate ./cmd/migrate

FROM alpine:3.23

RUN apk add --no-cache ca-certificates \
    && addgroup -S webguard \
    && adduser -S -G webguard -H webguard
COPY --from=backend-build /out/webguard-api /usr/local/bin/webguard-api
COPY --from=backend-build /out/webguard-migrate /usr/local/bin/webguard-migrate
COPY --from=frontend-build /src/frontend/dist /opt/webguard/frontend

ENV WEBGUARD_STATIC_DIR=/opt/webguard/frontend
USER webguard
EXPOSE 10000
CMD ["/bin/sh", "-c", "/usr/local/bin/webguard-migrate up && exec /usr/local/bin/webguard-api"]
