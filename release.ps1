# Derler, test eder ve yerelde zip paketi hazırlar. Hiçbir yere yüklemez.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
& .\build.ps1

$version = (Get-Content surum.json -Raw -Encoding utf8 | ConvertFrom-Json).surum
New-Item -ItemType Directory -Force artifacts | Out-Null
$zip = "artifacts\CryptonOpenDoor-$version.zip"
Compress-Archive -Path dist\* -DestinationPath $zip -Force
Write-Host "Paket hazır: $PSScriptRoot\$zip"
