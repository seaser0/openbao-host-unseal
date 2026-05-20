# syntax=docker/dockerfile:1.7

FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -buildid=" \
    -o /out/openbao-host-unseal ./cmd/openbao-host-unseal

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/openbao-host-unseal /openbao-host-unseal
USER nonroot:nonroot
ENTRYPOINT ["/openbao-host-unseal"]
