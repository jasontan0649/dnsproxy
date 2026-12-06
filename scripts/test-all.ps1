$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host 'Checking gofmt...'
go fmt ./...
if ($LASTEXITCODE -ne 0) { throw 'go fmt failed.' }
$Diff = git diff --exit-code
if ($LASTEXITCODE -ne 0) { throw 'Go files were not gofmt-clean. Review the formatting changes.' }

Write-Host 'Running go vet...'
go vet ./...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed.' }

Write-Host 'Running tests on the current operating system...'
go test ./...
if ($LASTEXITCODE -ne 0) { throw 'go test failed.' }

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

Write-Host 'All checks passed.'
