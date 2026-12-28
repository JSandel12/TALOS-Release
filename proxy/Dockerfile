# Multi-stage Dockerfile for Go Reverse Proxy Gateway
FROM golang:1.25-alpine AS builder

WORKDIR /app

# Download dependencies
COPY go.mod go.sum* ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binaries (proxy gateway + stdio MCP guard wrapper)
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /app/proxy-server ./cmd/server && \
    CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /app/talos-mcp ./cmd/talos-mcp

# Minimal production runtime stage
FROM alpine:3.19

RUN apk --no-cache add ca-certificates tzdata wget && \
    adduser -D -u 10001 -s /bin/sh appuser

WORKDIR /app
COPY --from=builder /app/proxy-server /app/proxy-server
COPY --from=builder /app/talos-mcp /app/talos-mcp
COPY --from=builder /app/internal/validator/policies.json /app/internal/validator/policies.json
COPY --from=builder /app/internal/validator/rules/ /app/internal/validator/rules/
COPY --from=builder /app/internal/dashboard/dashboard.html /app/internal/dashboard/dashboard.html

RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

ENTRYPOINT ["/app/proxy-server"]
