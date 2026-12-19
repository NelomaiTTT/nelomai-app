param(
    [string]$OutputDirectory = "",
    [string]$ServiceExecutable = "",
    [string]$GoExecutable = "go",
    [string]$PeerTestExecutable = ""
)

$ErrorActionPreference = "Stop"
# Upstream build.bat extracts verified ZIP files with tar. Git Bash prepends
# GNU tar, which cannot read ZIP; use Windows' ZIP-capable bsdtar explicitly.
$systemToolDirectory = [System.Environment]::SystemDirectory
$nativeTar = Join-Path $systemToolDirectory "tar.exe"
if (-not (Test-Path -LiteralPath $nativeTar -PathType Leaf)) {
    throw "Windows system tar.exe is required to extract the pinned toolchain ZIP archives"
}
$env:PATH = "$systemToolDirectory;$env:PATH"
& $nativeTar --version
if ($LASTEXITCODE -ne 0) {
    throw "Windows system tar.exe is unavailable"
}
$WireGuardWindowsCommit = "4e6726c23ae9c5cb58e0c9910f3b7515621d133d"
$WireGuardNtVersion = "1.1"
$WireGuardNtArchiveSha256 = "dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace"
$AmneziaWgWindowsCommit = "575626d8f8aa5b64114cf378a08e54bf852d909b"

$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root "src-tauri/windows/runtime"
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
$work = Join-Path ([System.IO.Path]::GetTempPath()) "nelomai-wireguard-runtime"
$source = Join-Path $work "wireguard-windows"
$amneziaSource = Join-Path $work "amneziawg-windows"
$archive = Join-Path $work "wireguard-nt.zip"
$expanded = Join-Path $work "wireguard-nt"
$embeddedFirewallPatch = Join-Path $root "patches/windows-embedded-firewall-permit.patch"

function Apply-EmbeddedFirewallPatch([string]$SourceDirectory) {
    # The pinned checkouts use different line endings. Both contain the same
    # blanket service permit. It must defer to the host firewall when the
    # vendor's block-untunneled policy is off.
    git -C $SourceDirectory -c core.whitespace=cr-at-eol apply --ignore-space-change $embeddedFirewallPatch
    if ($LASTEXITCODE -ne 0) { throw "Pinned embedded tunnel firewall patch no longer applies" }
}

if (Test-Path $work) {
    Remove-Item -Recurse -Force $work
}
New-Item -ItemType Directory -Force $work | Out-Null
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null

git init $source
git -C $source remote add origin https://github.com/WireGuard/wireguard-windows.git
git -C $source fetch --depth 1 origin $WireGuardWindowsCommit
git -C $source checkout --detach FETCH_HEAD
Apply-EmbeddedFirewallPatch $source
$downloadPatch = Join-Path $root "patches/wireguard-windows-toolchain-download.patch"
git -C $source apply --check --unidiff-zero $downloadPatch
if ($LASTEXITCODE -ne 0) { throw "Pinned WireGuard download patch no longer applies" }
git -C $source apply --unidiff-zero $downloadPatch
if ($LASTEXITCODE -ne 0) { throw "Failed to apply pinned WireGuard download patch" }
$wireGuardBuild = Join-Path $source "embeddable-dll-service/build.bat"
$WireGuardBuildMaximumAttempts = 3
for ($wireGuardBuildAttempt = 1; $wireGuardBuildAttempt -le $WireGuardBuildMaximumAttempts; $wireGuardBuildAttempt++) {
    & cmd.exe /d /c $wireGuardBuild
    $wireGuardBuildExitCode = $LASTEXITCODE
    if ($wireGuardBuildExitCode -eq 0) {
        break
    }
    if ($wireGuardBuildAttempt -eq $WireGuardBuildMaximumAttempts) {
        throw "WireGuard tunnel.dll build failed after $WireGuardBuildMaximumAttempts attempts with exit code $wireGuardBuildExitCode"
    }
    Write-Warning "WireGuard tunnel.dll build attempt $wireGuardBuildAttempt failed with exit code $wireGuardBuildExitCode; retrying cached bootstrap"
    Start-Sleep -Seconds (5 * $wireGuardBuildAttempt)
}

git init $amneziaSource
git -C $amneziaSource remote add origin https://github.com/amnezia-vpn/amneziawg-windows.git
git -C $amneziaSource fetch --depth 1 origin $AmneziaWgWindowsCommit
git -C $amneziaSource checkout --detach FETCH_HEAD
Apply-EmbeddedFirewallPatch $amneziaSource
$amneziaPreferredPatch = Join-Path $root "patches/amneziawg-windows-ipv4-preferred.patch"
git -C $amneziaSource -c core.whitespace=cr-at-eol apply --ignore-space-change $amneziaPreferredPatch
if ($LASTEXITCODE -ne 0) { throw "Pinned AmneziaWG IPv4 address patch no longer applies" }
$amneziaBuild = Join-Path $amneziaSource "build.cmd"
$amneziaBuildText = Get-Content -LiteralPath $amneziaBuild -Raw
$amneziaBuildOriginal = $amneziaBuildText
$amneziaBuildText = $amneziaBuildText.Replace(
    "go1.24.4.windows-amd64.zip b751a1136cb9d8a2e7ebb22c538c4f02c09b98138c7c8bfb78a54a4566c013b1",
    "go1.26.10.windows-amd64.zip 7ecd2d7260e82c59bcbd7f1077a07cee2dea607295b858df67195a1e4e09629b"
)
if ($amneziaBuildText -eq $amneziaBuildOriginal) {
    throw "Pinned AmneziaWG build script no longer contains the expected Go toolchain"
}
# The pinned callers download ZIPs without optional tar extraction arguments.
# Python handles the Go archive's UTF-8 paths independently of the system locale.
$amneziaArchiveExtractor = 'tar -xf %1 %~4 || exit /b 1'
if ([regex]::Matches($amneziaBuildText, [regex]::Escape($amneziaArchiveExtractor)).Count -ne 1) {
    throw "Pinned AmneziaWG build script no longer contains the expected ZIP extractor"
}
$amneziaBuildText = $amneziaBuildText.Replace(
    $amneziaArchiveExtractor,
    'python -m zipfile -e %1 . || exit /b 1'
)
Set-Content -LiteralPath $amneziaBuild -Value $amneziaBuildText -Encoding ASCII
$amneziaPathSource = Join-Path $amneziaSource "conf/path_windows.go"
$amneziaPathText = Get-Content -LiteralPath $amneziaPathSource -Raw
$amneziaKnownFolder = 'windows.FOLDERID_ProgramFiles'
if (-not $amneziaPathText.Contains($amneziaKnownFolder)) {
    throw "Pinned AmneziaWG path source no longer contains the expected known folder"
}
$amneziaPathText = $amneziaPathText.Replace(
    $amneziaKnownFolder,
    'windows.FOLDERID_ProgramData'
)
$amneziaDataDirectory = 'root = filepath.Join(root, "AmneziaWG")'
if (-not $amneziaPathText.Contains($amneziaDataDirectory)) {
    throw "Pinned AmneziaWG path source no longer contains the expected data directory"
}
$amneziaPathText = $amneziaPathText.Replace(
    $amneziaDataDirectory,
    'root = filepath.Join(root, "Nelomai", "AmneziaWG")'
)
Set-Content -LiteralPath $amneziaPathSource -Value $amneziaPathText -Encoding ASCII
& cmd.exe /c $amneziaBuild
if ($LASTEXITCODE -ne 0) {
    throw "AmneziaWG tunnel.dll build failed with exit code $LASTEXITCODE"
}

$archiveUrl = "https://download.wireguard.com/wireguard-nt/wireguard-nt-$WireGuardNtVersion.zip"
Invoke-WebRequest -UseBasicParsing $archiveUrl -OutFile $archive
$archiveHash = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
if ($archiveHash -ne $WireGuardNtArchiveSha256) {
    throw "WireGuardNT archive hash mismatch: $archiveHash"
}
Expand-Archive -Path $archive -DestinationPath $expanded

$tunnelDll = Join-Path $source "embeddable-dll-service/amd64/tunnel.dll"
$wireGuardDll = Join-Path $expanded "wireguard-nt/bin/amd64/wireguard.dll"
$wireGuardWindowsLicense = Join-Path $source "COPYING"
$wireGuardNtLicense = Join-Path $expanded "wireguard-nt/LICENSE.txt"
$amneziaTunnelDll = Join-Path $amneziaSource "x64/tunnel.dll"
$amneziaWindowsReadme = Join-Path $amneziaSource "README.md"
$wintunDll = Join-Path $amneziaSource ".deps/wintun/bin/amd64/wintun.dll"
$wintunLicense = Join-Path $amneziaSource ".deps/wintun/LICENSE.txt"
$amneziaGoLicense = Join-Path $root "vendor/amneziawg-go/LICENSE"
foreach ($required in @(
    $tunnelDll,
    $wireGuardDll,
    $wireGuardWindowsLicense,
    $wireGuardNtLicense,
    $amneziaTunnelDll,
    $amneziaWindowsReadme,
    $wintunDll,
    $wintunLicense,
    $amneziaGoLicense
)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required Windows runtime file is missing: $required"
    }
}

Copy-Item $tunnelDll (Join-Path $OutputDirectory "tunnel.dll") -Force
Copy-Item $wireGuardDll (Join-Path $OutputDirectory "wireguard.dll") -Force
Copy-Item $wireGuardWindowsLicense (Join-Path $OutputDirectory "WIREGUARD-WINDOWS-LICENSE.txt") -Force
Copy-Item $wireGuardNtLicense (Join-Path $OutputDirectory "WIREGUARD-NT-LICENSE.txt") -Force
Copy-Item $amneziaTunnelDll (Join-Path $OutputDirectory "amneziawg-tunnel.dll") -Force
Copy-Item $amneziaWindowsReadme (Join-Path $OutputDirectory "AMNEZIAWG-WINDOWS-README.txt") -Force
Copy-Item $wintunDll (Join-Path $OutputDirectory "wintun.dll") -Force
Copy-Item $wintunLicense (Join-Path $OutputDirectory "WINTUN-LICENSE.txt") -Force
Copy-Item $amneziaGoLicense (Join-Path $OutputDirectory "AMNEZIAWG-GO-LICENSE.txt") -Force

# Build only from this checkout's exact gitlinks and patches in a fresh temp
# tree. Peer test bytes are CI-only and must never enter the installed payload.
$workerBuild = Join-Path $work "windows-worker"
$workerArguments = @((Join-Path $root "workers/windows-go/build.py"), "--output", $workerBuild, "--go", $GoExecutable, "--download")
if ($PeerTestExecutable) {
    $PeerTestExecutable = [System.IO.Path]::GetFullPath($PeerTestExecutable)
    if ($PeerTestExecutable.Equals($OutputDirectory, [StringComparison]::OrdinalIgnoreCase) -or
        $PeerTestExecutable.StartsWith($OutputDirectory + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Peer test executable must be outside the runtime payload"
    }
    $workerArguments += "--test"
}
& python @workerArguments
if ($LASTEXITCODE -ne 0) { throw "Pinned Windows worker build failed with exit code $LASTEXITCODE" }
Copy-Item -LiteralPath (Join-Path $workerBuild "nelomai-windows-worker.exe") -Destination (Join-Path $OutputDirectory "nelomai-windows-worker.exe") -Force
if ($PeerTestExecutable) {
    Copy-Item -LiteralPath (Join-Path $workerBuild "windows-worker.test.exe") -Destination $PeerTestExecutable
}

$metadata = [ordered]@{
    wireguard_windows_commit = $WireGuardWindowsCommit
    wireguard_nt_version = $WireGuardNtVersion
    wireguard_nt_archive_sha256 = $WireGuardNtArchiveSha256
    tunnel_dll_sha256 = (Get-FileHash -Algorithm SHA256 (Join-Path $OutputDirectory "tunnel.dll")).Hash.ToLowerInvariant()
    wireguard_dll_sha256 = (Get-FileHash -Algorithm SHA256 (Join-Path $OutputDirectory "wireguard.dll")).Hash.ToLowerInvariant()
    amneziawg_windows_commit = $AmneziaWgWindowsCommit
    amneziawg_tunnel_dll_sha256 = (Get-FileHash -Algorithm SHA256 (Join-Path $OutputDirectory "amneziawg-tunnel.dll")).Hash.ToLowerInvariant()
    wintun_version = "0.14.1"
    wintun_dll_sha256 = (Get-FileHash -Algorithm SHA256 (Join-Path $OutputDirectory "wintun.dll")).Hash.ToLowerInvariant()
    worker_exe_sha256 = (Get-FileHash -Algorithm SHA256 (Join-Path $OutputDirectory "nelomai-windows-worker.exe")).Hash.ToLowerInvariant()
    worker_amneziawg_go_commit = (& git -C $root rev-parse HEAD:vendor/amneziawg-go)
    worker_amneziawg_android_commit = (& git -C $root rev-parse HEAD:vendor/amneziawg-android)
}
$metadata | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $OutputDirectory "windows-runtime.json")

# Task 9 must build the service first and sign the complete versioned manifest.
# Keep the existing metadata as diagnostics; it is not an authentication source.
if (-not $ServiceExecutable) {
    $ServiceExecutable = Join-Path $root "target/x86_64-pc-windows-msvc/release/nelomai-windows-service.exe"
}
if (-not (Test-Path -LiteralPath $ServiceExecutable -PathType Leaf)) {
    throw "Versioned Windows service executable is required: $ServiceExecutable"
}
Copy-Item -LiteralPath $ServiceExecutable -Destination (Join-Path $OutputDirectory "nelomai-windows-service.exe") -Force
$engineDirectory = Join-Path $OutputDirectory "engines/latest/0.2.20"
$dispatcherDirectory = Join-Path $OutputDirectory "dispatcher/1"
New-Item -ItemType Directory -Force $engineDirectory, $dispatcherDirectory | Out-Null
Get-ChildItem -LiteralPath $OutputDirectory -File | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $engineDirectory -Force
}
Copy-Item -LiteralPath $ServiceExecutable -Destination (Join-Path $dispatcherDirectory "nelomai-windows-service.exe") -Force
