FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:8.0.428 AS clragent
WORKDIR /src
COPY agents/clr/clrscan.csproj agents/clr/global.json agents/clr/nuget.config agents/clr/packages.lock.json ./
RUN dotnet restore clrscan.csproj --configfile nuget.config --locked-mode
COPY agents/clr/Program.cs ./
RUN dotnet publish clrscan.csproj -c Release --self-contained false --no-restore -o /out

FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY agents ./agents
COPY assets ./assets
COPY cmd ./cmd
COPY action ./action
COPY ai ./ai
COPY buildinfo ./buildinfo
COPY collector ./collector
COPY feed ./feed
COPY ioc ./ioc
COPY model ./model
COPY oscodec ./oscodec
COPY recovery ./recovery
COPY report ./report
COPY rules ./rules
COPY scan ./scan
COPY web ./web
COPY --from=clragent /out/ ./agents/clr/publish/
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -buildvcs=false -o /out/guardian ./cmd/guardian

FROM alpine:3.22
RUN apk add --no-cache ca-certificates \
    && mkdir -p /var/lib/guardian \
    && chown 65532:65532 /var/lib/guardian
COPY --from=build /out/guardian /usr/local/bin/guardian
ENV HOME=/var/lib/guardian
WORKDIR /var/lib/guardian
USER 65532:65532
EXPOSE 8088
ENTRYPOINT ["/usr/local/bin/guardian", "-addr", "0.0.0.0:8088", "-no-open"]
