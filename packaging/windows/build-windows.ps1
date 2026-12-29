# Build the Windows release artifacts from a compiled veyhost-app.exe:
#   veyhost-<version>-windows-<arch>.msi            (WiX, per-user)
#   veyhost-<version>-windows-<arch>-setup.exe      (NSIS, per-user)
#   veyhost-<version>-windows-<arch>-portable.zip   (portable, data beside exe)
#
# Usage (PowerShell, from the repo root, after
# `cargo build --release -p veyhost-app` with the MSVC toolchain):
#   packaging\windows\build-windows.ps1 [-Bin target\release\veyhost-app.exe] [-Out dist]
# Env: VERSION, ARCH (x86_64|aarch64), SIGN_CERT_THUMBPRINT +
#      TIMESTAMP_URL to Authenticode-sign exe/installers with
#      signtool when a certificate is available (docs/packaging.md).
param(
    [string]$Bin = "target\release\veyhost-app.exe",
    [string]$Out = "dist"
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not (Test-Path $Bin)) { throw "binary not found: $Bin (build: cargo build --release -p veyhost-app)" }
$Version = if ($env:VERSION) { $env:VERSION } else {
    (Select-String -Path (Join-Path $Root "Cargo.toml") -Pattern '^version = "(.*)"').Matches[0].Groups[1].Value
}
$Arch = if ($env:ARCH) { $env:ARCH } else { "x86_64" }
$WixArch = if ($Arch -eq "aarch64") { "arm64" } else { "x64" }
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
Write-Host "== Veyhost $Version windows-$Arch from $Bin"

# Binary icons may be absent from a fresh checkout (text-only push
# paths drop them); regenerate placeholders instead of failing.
$IconIco = Join-Path $Root "packaging\icons\veyhost.ico"
if (-not (Test-Path $IconIco)) {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
    if ($py) { & $py.Source (Join-Path $Root "packaging\icons\generate-icons.py") }
    if (-not (Test-Path $IconIco)) { Write-Warning "no icon available; packaging without it" }
}

function Invoke-Sign([string]$Path) {
    if ($env:SIGN_CERT_THUMBPRINT) {
        $ts = if ($env:TIMESTAMP_URL) { $env:TIMESTAMP_URL } else { "http://timestamp.digicert.com" }
        & signtool sign /sha1 $env:SIGN_CERT_THUMBPRINT /fd SHA256 /tr $ts /td SHA256 $Path
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $Path" }
    } else {
        Write-Warning "unsigned: $Path (set SIGN_CERT_THUMBPRINT to sign; SmartScreen will warn users)"
    }
}

# Sign the exe before packaging so the installed binary is signed.
Invoke-Sign $Bin

# ---- portable zip ---------------------------------------------------
$Port = Join-Path $env:TEMP "veyhost-$Version-windows-$Arch-portable"
Remove-Item -Recurse -Force $Port -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $Port "data") | Out-Null
Copy-Item $Bin (Join-Path $Port "veyhost.exe")
New-Item -ItemType File (Join-Path $Port "veyhost.portable") | Out-Null
Copy-Item (Join-Path $Root "packaging\README-portable.txt") (Join-Path $Port "README.txt")
if (Test-Path $IconIco) { Copy-Item $IconIco $Port }
Compress-Archive -Path $Port -DestinationPath (Join-Path $Out "veyhost-$Version-windows-$Arch-portable.zip") -Force
Write-Host "portable: $Out\veyhost-$Version-windows-$Arch-portable.zip"
Copy-Item $Bin (Join-Path $Out "veyhost-$Version-windows-$Arch-portable.exe")
Write-Host "portable-bin: $Out\veyhost-$Version-windows-$Arch-portable.exe"

# ---- MSI (WiX v4) -----------------------------------------------------
if ((Get-Command wix -ErrorAction SilentlyContinue) -and (Test-Path $IconIco)) {
    $Msi = Join-Path $Out "veyhost-$Version-windows-$Arch.msi"
    $SourceDir = (Resolve-Path (Split-Path $Bin)).Path
    Push-Location $Root
    & wix build packaging\windows\veyhost.wxs -arch $WixArch `
        -d "Version=$Version" -d "SourceDir=$SourceDir" -o $Msi
    Pop-Location
    if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
    Invoke-Sign $Msi
    Write-Host "msi:      $Msi"
} else {
    Write-Warning "wix or icon not found; skipping MSI"
}

# ---- NSIS setup -------------------------------------------------------
if (Get-Command makensis -ErrorAction SilentlyContinue) {
    $Setup = Join-Path $Out "veyhost-$Version-windows-$Arch-setup.exe"
    $NsisArgs = @("-DVERSION=$Version", "-DSOURCE_EXE=$((Resolve-Path $Bin).Path)", "-DOUTFILE=$Setup")
    if (Test-Path $IconIco) { $NsisArgs += "-DICON=$IconIco" }
    & makensis @NsisArgs (Join-Path $Root "packaging\windows\veyhost.nsi")
    if ($LASTEXITCODE -ne 0) { throw "makensis failed" }
    Invoke-Sign $Setup
    Write-Host "nsis:     $Setup"
} else {
    Write-Warning "makensis not found (choco install nsis); skipping NSIS setup"
}
