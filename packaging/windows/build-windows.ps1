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
if (-not (Test-Path $Bin -PathType Leaf)) { throw "binary not found: $Bin (build: cargo build --release -p veyhost-app)" }
$Version = if ($env:VERSION) { $env:VERSION } else {
    (Select-String -Path (Join-Path $Root "Cargo.toml") -Pattern '^version = "(.*)"').Matches[0].Groups[1].Value
}
$Arch = if ($env:ARCH) { $env:ARCH } else { "x86_64" }
# Numeric-only form for MSI/NSIS version resources (issue #66):
# 0.2.0-beta.1 -> 0.2.0. Full semver stays in file names and the
# uninstall DisplayVersion. Note a prerelease MSI therefore has
# the same ProductVersion as its release; MajorUpgrade still
# replaces it because the ProductCode changes per build.
$NumericVersion = ($Version -split '[-+]')[0]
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

# Resolve an external tool to an existing *file* by full path.
# CI installs (choco NSIS, dotnet-tool WiX) land in known
# directories that are not always on PATH in the next step, and a
# stale choco shim can shadow the real exe, so known install dirs
# win over PATH. Env overrides are defensive: a candidate that is
# a directory (e.g. the runner's WIX=C:\Program Files (x86)\WiX
# Toolset v3.14\ variable) is searched for <name>.exe inside it
# (and bin\<name>.exe) instead of being invoked as an executable;
# a directory without the exe is skipped, never returned.
# Missing tool = clear failure, never a silently skipped installer.
function Resolve-Tool([string]$Name, [string[]]$Candidates) {
    $exe = "$Name.exe"
    foreach ($c in $Candidates) {
        if (-not $c) { continue }
        if (Test-Path $c -PathType Leaf) { return (Resolve-Path $c).Path }
        if (Test-Path $c -PathType Container) {
            foreach ($sub in @($exe, "bin\$exe")) {
                $inner = Join-Path $c $sub
                if (Test-Path $inner -PathType Leaf) { return (Resolve-Path $inner).Path }
            }
        }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source -PathType Leaf)) { return $cmd.Source }
    throw "$Name not found (looked in: $($Candidates -join '; '); and PATH). Install it first (NSIS: choco install nsis; WiX: dotnet tool install --global wix --version 5.0.2)."
}

function Invoke-Sign([string]$Path) {
    if ($env:SIGN_CERT_THUMBPRINT) {
        $ts = if ($env:TIMESTAMP_URL) { $env:TIMESTAMP_URL } else { "http://timestamp.digicert.com" }
        $kits = @(Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | ForEach-Object { $_.FullName })
        $signtool = Resolve-Tool "signtool" (@($env:SIGNTOOL) + $kits)
        & $signtool sign /sha1 $env:SIGN_CERT_THUMBPRINT /fd SHA256 /tr $ts /td SHA256 $Path
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $Path" }
    } else {
        Write-Warning "unsigned: $Path (set SIGN_CERT_THUMBPRINT to sign; SmartScreen will warn users)"
    }
}

$MakensisCandidates = @($env:MAKENSIS,
    "C:\Program Files (x86)\NSIS\makensis.exe",
    "C:\Program Files\NSIS\makensis.exe")
if ($env:ProgramData) {
    $MakensisCandidates += Join-Path $env:ProgramData "chocolatey\lib\nsis\tools\makensis.exe"
}
$Makensis = Resolve-Tool "makensis" $MakensisCandidates
# veyhost.wxs is WiX v4 schema, so the dotnet-tool wix.exe (v4/v5)
# must win over any v3 install: the runner's WIX env var points at
# the v3.14 directory, which has no wix.exe and is skipped by
# Resolve-Tool's directory handling.
$WixCandidates = @()
if ($env:USERPROFILE) {
    $WixCandidates += Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
}
$WixCandidates += $env:WIX
$Wix = Resolve-Tool "wix" $WixCandidates
Write-Host "makensis: $Makensis"
Write-Host "wix:      $Wix"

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
if (Test-Path $IconIco) {
    $Msi = Join-Path $Out "veyhost-$Version-windows-$Arch.msi"
    $SourceDir = (Resolve-Path (Split-Path $Bin)).Path
    Push-Location $Root
    try {
        & $Wix build packaging\windows\veyhost.wxs -arch $WixArch `
            -d "Version=$NumericVersion" -d "SourceDir=$SourceDir" -o $Msi
        $wixExit = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($wixExit -ne 0) { throw "wix build failed (exit $wixExit)" }
    Invoke-Sign $Msi
    Write-Host "msi:      $Msi"
} else {
    throw "icon not found: $IconIco (required for MSI)"
}

# ---- NSIS setup -------------------------------------------------------
$Setup = Join-Path $Out "veyhost-$Version-windows-$Arch-setup.exe"
$NsisArgs = @("-DVERSION=$Version", "-DNUMERIC_VERSION=$NumericVersion", "-DSOURCE_EXE=$((Resolve-Path $Bin).Path)", "-DOUTFILE=$Setup")
if (Test-Path $IconIco) { $NsisArgs += "-DICON=$IconIco" }
& $Makensis @NsisArgs (Join-Path $Root "packaging\windows\veyhost.nsi")
if ($LASTEXITCODE -ne 0) { throw "makensis failed (exit $LASTEXITCODE)" }
Invoke-Sign $Setup
Write-Host "nsis:     $Setup"
