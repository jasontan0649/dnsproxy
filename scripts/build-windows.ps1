
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# Build metadata
$Version = if ($env:VERSION) {
    $env:VERSION
} else {
    '0.1.0-dev'
}

# Git is optional during initial development.
$Commit = 'not-set'
$GitCommand = Get-Command git -ErrorAction SilentlyContinue
$GitMarker = Join-Path $Root '.git'

if ($GitCommand -and (Test-Path -LiteralPath $GitMarker)) {
    try {
        $GitOutput = & $GitCommand.Source -C $Root rev-parse --short HEAD 2>$null

        if ($LASTEXITCODE -eq 0 -and $GitOutput) {
            $Commit = ($GitOutput | Select-Object -First 1).Trim()
        }
    }
    catch {
        $Commit = 'not-set'
    }
}

$BuildTime = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

# Prepare output directory
New-Item -ItemType Directory -Force -Path 'dist/windows-amd64' | Out-Null

# Configure cross-platform Go compiler
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'

# Build executable
$LdFlags = "-s -w -X main.version=$Version -X main.commit=$Commit -X main.buildTime=$BuildTime"

Write-Host "Building DNS Proxy 2.0..."
Write-Host "Version: $Version"
Write-Host "Commit: $Commit"
Write-Host "Target: Windows AMD64"

go build -trimpath -ldflags $LdFlags -o 'dist/windows-amd64/dnsproxy.exe' ./cmd/dnsproxy

if ($LASTEXITCODE -ne 0) {
    throw 'Windows build failed.'
}

Write-Host ""
Write-Host "Build successful!" -ForegroundColor Green
Write-Host "Output: dist/windows-amd64/dnsproxy.exe"
