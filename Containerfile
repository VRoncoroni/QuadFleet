# syntax=docker/dockerfile:1
# Control-plane image: a static binary on a distroless, non-root base.
FROM docker.io/library/golang:1.26.11 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/vroncoroni/quadfleet/internal/version.Version=${VERSION} -X github.com/vroncoroni/quadfleet/internal/version.Commit=${COMMIT} -X github.com/vroncoroni/quadfleet/internal/version.Date=${DATE}" \
      -o /out/quadfleet-server ./cmd/quadfleet-server \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="QuadFleet server" \
      org.opencontainers.image.description="Centralized web console for Podman Quadlet (systemd --user) fleets" \
      org.opencontainers.image.source="https://github.com/vroncoroni/quadfleet" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/quadfleet-server /usr/local/bin/quadfleet-server
COPY --from=build --chown=65532:65532 /out/data /var/lib/quadfleet
USER 65532:65532
EXPOSE 8080
VOLUME ["/var/lib/quadfleet"]
ENTRYPOINT ["/usr/local/bin/quadfleet-server"]
CMD ["serve", "--config", "/etc/quadfleet/server.yaml"]
