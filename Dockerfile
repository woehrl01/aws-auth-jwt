# Build stage
FROM golang:1.27.4-alpine AS build
WORKDIR /app

# download dependencies
COPY go.mod go.sum ./
COPY sdk/go.mod sdk/go.sum ./sdk/
RUN go mod download

# build
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -a -ldflags="-w -s" -o aws_auth_jwt ./server

# Download ca-certificates
RUN apk add -U --no-cache ca-certificates

# Final stage
FROM scratch
COPY --from=build /app/aws_auth_jwt /aws_auth_jwt
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
USER 65532:65532
CMD ["/aws_auth_jwt"]
