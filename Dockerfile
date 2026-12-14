# syntax=docker/dockerfile:1
#
# The report service image, built the same way as the relay's: pinned base images, a
# static binary with no paths, build IDs or VCS stamps, timestamps fixed by
# SOURCE_DATE_EPOCH. See docs/deploy.md.

FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS=linux TARGETARCH=amd64
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.version=$VERSION" -o /out/report ./cmd/report \
 && mkdir -p /out/data/reports /out/data/certs

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/report /report
COPY --from=build --chown=65532:65532 /out/data /var/lib/achatroom-report
USER 65532:65532
EXPOSE 443
ENTRYPOINT ["/report"]
