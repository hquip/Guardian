#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
project="$root/internal/collector/clragent"
publish="$project/publish"

publish_agent() (
    cd "$1"
    dotnet restore clrscan.csproj --configfile nuget.config --locked-mode
    dotnet publish clrscan.csproj -c Release --self-contained false --no-restore -o "$2"
)

manifest() (
    cd "$1"
    find . -type f ! -path './.gitkeep' -exec sha256sum {} + | LC_ALL=C sort
)

case "${1:-build}" in
    build)
        rm -f "$publish"/*.dll "$publish"/*.json
        publish_agent "$project" "$publish"
        ;;
    verify)
        work="$(mktemp -d)"
        trap 'rm -rf "$work"' EXIT
        export NUGET_PACKAGES="$work/packages"
        for n in 1 2; do
            mkdir "$work/src$n"
            cp "$project"/{Program.cs,clrscan.csproj,global.json,nuget.config,packages.lock.json} "$work/src$n/"
            publish_agent "$work/src$n" "$work/out$n"
            manifest "$work/out$n" > "$work/sha$n"
        done
        diff -u "$work/sha1" "$work/sha2"
        printf '%s\n' 'Independent CLR agent builds match (SHA-256).'
        if [[ -f "$publish/clrscan.dll" ]]; then
            manifest "$publish" > "$work/sha-bundled"
            diff -u "$work/sha1" "$work/sha-bundled"
            printf '%s\n' 'Bundled CLR agent files match (SHA-256).'
        fi
        ;;
    *)
        printf 'Usage: %s [build|verify]\n' "$0" >&2
        exit 2
        ;;
esac
