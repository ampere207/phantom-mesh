FROM golang:1.25-alpine AS builder
WORKDIR /app
COPY main.go .
RUN go mod init phantommesh/deceptive && \
    CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /fake-service ./main.go

FROM scratch
COPY --from=builder /fake-service /fake-service
EXPOSE 9090
ENTRYPOINT ["/fake-service"]
