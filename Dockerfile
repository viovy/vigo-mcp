# OSS leaf image for vigo-mcp (zero direct DB, Docker, or kubectl dependencies).
FROM golang:1.26-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG GIT_VERSION=0.1.0-dev
ARG GIT_COMMIT=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
  -ldflags="-s -w -X main.version=${GIT_VERSION} -X main.commit=${GIT_COMMIT}" \
  -o /out/vigo-mcp ./cmd/vigo-mcp

FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
  && adduser -D -H -u 10001 vigomcp \
  && mkdir -p /var/lib/vigo-mcp/audit \
  && chown -R 10001:10001 /var/lib/vigo-mcp
COPY --from=build /out/vigo-mcp /usr/local/bin/vigo-mcp
USER vigomcp
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/vigo-mcp"]
CMD ["serve"]
