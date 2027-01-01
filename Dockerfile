FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/baffle ./cmd/baffle

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/baffle /baffle
COPY baffle.yaml /etc/baffle/baffle.yaml
EXPOSE 8080 9090
USER nonroot:nonroot
ENTRYPOINT ["/baffle", "-config", "/etc/baffle/baffle.yaml"]
