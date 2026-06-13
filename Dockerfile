# --- build stage ----------------------------------------------------------
FROM golang:1.26-alpine AS build

WORKDIR /src

# Cache module downloads in their own layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Build a static binary with no cgo so it runs in a scratch image.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/resolver ./cmd/resolver

# --- runtime stage --------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/resolver /resolver

# 53/udp+tcp: DNS   9153/tcp: metrics + health
EXPOSE 53/udp 53/tcp 9153/tcp

ENTRYPOINT ["/resolver"]
CMD ["-dns", ":53", "-metrics", ":9153"]
