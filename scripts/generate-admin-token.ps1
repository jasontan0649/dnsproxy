$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$TokenDirectory = Join-Path $Root '.local-data'
$TokenPath = Join-Path $TokenDirectory 'admin.token'

New-Item -ItemType Directory -Force -Path $TokenDirectory | Out-Null

$Bytes = New-Object byte[] 32
$Generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $Generator.GetBytes($Bytes)
}
finally {
    $Generator.Dispose()
}

$Token = [Convert]::ToBase64String($Bytes)
[System.IO.File]::WriteAllText($TokenPath, $Token, [System.Text.Encoding]::ASCII)

Write-Host "Admin token created at: $TokenPath" -ForegroundColor Green
Write-Host 'Retrieve it locally with: Get-Content .\.local-data\admin.token'
Write-Host 'Do not commit this token or share it in logs, screenshots, or chat.' -ForegroundColor Yellow
