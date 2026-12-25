# Crypton OpenDoor: test ve tek dosya EXE.
# Kullanım: powershell -ExecutionPolicy Bypass -File .\build.ps1
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
Set-Location $PSScriptRoot

dotnet test tests/Crypton.OpenDoor.Tests -c Release
if ($LASTEXITCODE) { throw 'Testler başarısız.' }

if (Test-Path dist) { Remove-Item dist -Recurse -Force }
$version = (Get-Content surum.json -Raw -Encoding utf8 | ConvertFrom-Json).surum
dotnet publish src/CryptonOpenDoor/CryptonOpenDoor.csproj -c Release -r win-x64 --self-contained true -o dist -p:Version=$version `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
if ($LASTEXITCODE) { throw 'Derleme başarısız.' }

Copy-Item docs\KULLANIM.md dist
$hash = (Get-FileHash dist\CryptonOpenDoor.exe -Algorithm SHA256).Hash
"SHA256  $hash  CryptonOpenDoor.exe" | Set-Content dist\SHA256SUMS.txt -Encoding ascii
Write-Host "Hazır: $PSScriptRoot\dist\CryptonOpenDoor.exe"
