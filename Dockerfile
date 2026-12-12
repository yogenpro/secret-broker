# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=arm64

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/secret-broker ./cmd/secret-broker

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder --chmod=0555 /out/secret-broker /secret-broker

ENTRYPOINT ["/secret-broker"]
