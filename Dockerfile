# Multi-stage standalone Comlink exchange + Elixir/OTP switch image.
FROM golang:1.26-bookworm AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY admission/ ./admission/
COPY introduction/ ./introduction/
COPY delivery/ ./delivery/
COPY actioncard/ ./actioncard/
COPY handset/ ./handset/
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOWORK=off go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/comlink-exchange ./cmd/comlink-exchange && \
    CGO_ENABLED=0 GOWORK=off go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/comlink-cluster ./cmd/comlink-cluster && \
    CGO_ENABLED=0 GOWORK=off go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/comlink ./cmd/comlink

FROM elixir:1.18-otp-27-slim AS otp-build
WORKDIR /build
COPY exchange/ ./
RUN mix test && MIX_ENV=prod mix escript.build

FROM elixir:1.18-otp-27-slim
ENV ERL_CRASH_DUMP_SECONDS=0
WORKDIR /opt/comlink/bin
COPY --from=otp-build /build/comlink_switch ./
COPY --from=go-build /out/comlink-exchange /out/comlink-cluster /out/comlink ./
RUN mkdir -p /var/lib/comlink && chown 65534:65534 /var/lib/comlink
USER 65534:65534
ENTRYPOINT ["/opt/comlink/bin/comlink-exchange"]
CMD ["--help"]
