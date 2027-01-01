[CmdletBinding()]
param(
    [ValidateSet("build", "verify")]
    [string]$Action = "build"
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Project = Join-Path $Root "agents\clr"
$Publish = Join-Path $Project "publish"

function Publish-ClrAgent {
    param(
        [string]$SourceDir,
        [string]$OutputDir
    )
    Push-Location $SourceDir
    try {
        & dotnet restore clrscan.csproj --configfile nuget.config --locked-mode
        if ($LASTEXITCODE -ne 0) { throw "dotnet restore failed ($LASTEXITCODE)" }
        & dotnet publish clrscan.csproj -c Release --self-contained false --no-restore -o $OutputDir
        if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

function Get-ClrManifest {
    param([string]$Dir)
    $base = (Resolve-Path $Dir).Path.TrimEnd('\', '/')
    Get-ChildItem -Path $base -Recurse -File |
        Where-Object { $_.Name -ne ".gitkeep" } |
        ForEach-Object {
            $rel = $_.FullName.Substring($base.Length + 1).Replace('\', '/')
            $hash = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLowerInvariant()
            "$hash  ./$rel"
        } |
        Sort-Object -Culture ([System.Globalization.CultureInfo]::InvariantCulture)
}

switch ($Action) {
    "build" {
        if (-not (Test-Path $Publish)) {
            New-Item -ItemType Directory -Path $Publish -Force | Out-Null
        }
        Get-ChildItem -Path $Publish -File -Include "*.dll", "*.json" -ErrorAction SilentlyContinue | Remove-Item -Force
        Publish-ClrAgent -SourceDir $Project -OutputDir $Publish
    }
    "verify" {
        $Work = Join-Path ([System.IO.Path]::GetTempPath()) ("guardian-clr-verify-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $Work -Force | Out-Null
        $oldNuget = $env:NUGET_PACKAGES
        try {
            $env:NUGET_PACKAGES = Join-Path $Work "packages"
            $files = @("Program.cs", "clrscan.csproj", "global.json", "nuget.config", "packages.lock.json")
            foreach ($n in 1, 2) {
                $src = Join-Path $Work "src$n"
                $out = Join-Path $Work "out$n"
                New-Item -ItemType Directory -Path $src -Force | Out-Null
                foreach ($f in $files) {
                    Copy-Item (Join-Path $Project $f) (Join-Path $src $f)
                }
                Publish-ClrAgent -SourceDir $src -OutputDir $out
                $manifest = Get-ClrManifest -Dir $out
                Set-Variable -Name "sha$n" -Value ($manifest -join "`n")
            }
            if ($sha1 -ne $sha2) {
                Write-Error "Independent CLR agent builds differed!`n--- build 1 ---`n$sha1`n--- build 2 ---`n$sha2"
                exit 1
            }
            Write-Output "Independent CLR agent builds match (SHA-256)."
            if (Test-Path (Join-Path $Publish "clrscan.dll")) {
                $bundled = (Get-ClrManifest -Dir $Publish) -join "`n"
                if ($sha1 -ne $bundled) {
                    Write-Error "Bundled CLR agent files differ from reproducible build!`n--- clean ---`n$sha1`n--- bundled ---`n$bundled"
                    exit 1
                }
                Write-Output "Bundled CLR agent files match (SHA-256)."
            }
        } finally {
            $env:NUGET_PACKAGES = $oldNuget
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Work
        }
    }
}
