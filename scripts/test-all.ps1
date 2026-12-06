$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host 'Checking Go formatting...'
$GoFiles = Get-ChildItem -Path 'cmd', 'internal' -Recurse -Filter '*.go' -File
$Unformatted = @()
foreach ($File in $GoFiles) {
    $Result = & gofmt -l $File.FullName
    if ($Result) { $Unformatted += $Result }
}
if ($Unformatted.Count -gt 0) {
    $Unformatted | ForEach-Object { Write-Host "Not gofmt-clean: $_" -ForegroundColor Red }
    throw 'Run gofmt -w ./cmd ./internal and retry.'
}

Write-Host 'Running go vet...'
go vet ./...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed.' }

Write-Host 'Running tests on the current operating system...'
go test ./...
if ($LASTEXITCODE -ne 0) { throw 'go test failed.' }

$PreviousGOOS = $env:GOOS
$PreviousGOARCH = $env:GOARCH
$PreviousCGO = $env:CGO_ENABLED
try {
    Write-Host 'Cross-compiling Windows AMD64...'
    New-Item -ItemType Directory -Force -Path 'dist/check-windows' | Out-Null
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    go build -o 'dist/check-windows/dnsproxy.exe' ./cmd/dnsproxy
    if ($LASTEXITCODE -ne 0) { throw 'Windows cross-build failed.' }

    Write-Host 'Cross-compiling Linux AMD64...'
    New-Item -ItemType Directory -Force -Path 'dist/check-linux' | Out-Null
    $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    go build -o 'dist/check-linux/dnsproxy' ./cmd/dnsproxy
    if ($LASTEXITCODE -ne 0) { throw 'Linux cross-build failed.' }

    Write-Host 'Cross-compiling Linux ARM64...'
    New-Item -ItemType Directory -Force -Path 'dist/check-linux-arm64' | Out-Null
    $env:GOOS = 'linux'; $env:GOARCH = 'arm64'; $env:CGO_ENABLED = '0'
    go build -o 'dist/check-linux-arm64/dnsproxy' ./cmd/dnsproxy
    if ($LASTEXITCODE -ne 0) { throw 'Linux ARM64 cross-build failed.' }
}
finally {
    if ($null -eq $PreviousGOOS) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $PreviousGOOS }
    if ($null -eq $PreviousGOARCH) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $PreviousGOARCH }
    if ($null -eq $PreviousCGO) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $PreviousCGO }
}

Write-Host 'All checks passed.' -ForegroundColor Green
