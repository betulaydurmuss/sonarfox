FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/sonarfox ./cmd/sonarfox

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sonarfox /usr/local/bin/sonarfox
USER nonroot:nonroot
EXPOSE 8761
ENTRYPOINT ["/usr/local/bin/sonarfox"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8761", "-listen-any"]
