# node:26-alpine
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS web
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ web/
RUN mkdir -p web/dist && node web/build.mjs

# golang:1.27.4-alpine
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/embed.go web/embed.go
COPY --from=web /src/web/dist web/dist
ARG VERSION=dev
ARG SOURCE_DATE_EPOCH
RUN GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build \
    -ldflags "-s -w -buildid= -X 'main.version=${VERSION}'" \
    -o /out/safeftp ./cmd/safeftp
# Empty cache dir, shipped so a new named volume inherits 65532 ownership.
RUN mkdir -p /out/cache

# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/saddemu/safeftp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/safeftp /safeftp
COPY --from=build --chown=65532:65532 --chmod=0700 /out/cache /var/cache/safeftp
USER 65532:65532
EXPOSE 5803
ENTRYPOINT ["/safeftp"]
CMD ["serve","-config","/etc/safeftp/config.yaml"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD ["/safeftp","healthcheck"]
