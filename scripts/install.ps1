$ErrorActionPreference = "Stop"

$TutelaRepo = if ($env:TUTELA_REPO) { $env:TUTELA_REPO } else { "YOUR_GITHUB_USER/tutela" }
$InstallDir = if ($env:TUTELA_INSTALL_DIR) { $env:TUTELA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "tutela\bin" }

if ($TutelaRepo -eq "YOUR_GITHUB_USER/tutela") {
    Write-Warning "TUTELA_REPO is set to placeholder 'YOUR_GITHUB_USER/tutela'. Set `$env:TUTELA_REPO or update scripts/install.ps1."
}

function Get-TutelaArch {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($arch) {
        "x64"   { return "amd64" }
        "arm64" { return "arm64" }
        default {
            if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { return "arm64" }
            if ($env:PROCESSOR_ARCHITECTURE -eq "AMD64") { return "amd64" }
            throw "Unsupported architecture: $arch ($env:PROCESSOR_ARCHITECTURE)"
        }
    }
}

$Arch = Get-TutelaArch
if ($env:TUTELA_VERSION) {
    $Tag = $env:TUTELA_VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$TutelaRepo/releases/latest" -Headers @{ "User-Agent" = "tutela-installer" }
    $Tag = $Release.tag_name
}
if ([string]::IsNullOrWhiteSpace($Tag)) {
    throw "Failed to resolve latest release tag for $TutelaRepo."
}

$Version = $Tag.TrimStart("v")
$Archive = "tutela_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$TutelaRepo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tutela-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"

    Write-Host "Downloading Tutela $Tag (windows/$Arch)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedLine = Get-Content -Path $ChecksumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($Archive))$" } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Checksum entry for $Archive not found in checksums.txt."
    }
    $ExpectedSha = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 verification failed for $Archive (expected $ExpectedSha, got $ActualSha)."
    }
    Write-Host "SHA-256 verified ($ActualSha)."

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $ExeSource = Join-Path $ExtractDir "tutela.exe"
    $ExeDest = Join-Path $InstallDir "tutela.exe"
    Copy-Item -Path $ExeSource -Destination $ExeDest -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Segments = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
        $Segments = $UserPath.Split(";") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $NormalizedInstall = $InstallDir.TrimEnd("\").ToLowerInvariant()
    $AlreadyPresent = $Segments | Where-Object { $_.TrimEnd("\").ToLowerInvariant() -eq $NormalizedInstall }
    if (-not $AlreadyPresent) {
        $NewUserPath = ($Segments + $InstallDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        Write-Host "Added $InstallDir to user PATH."
    }
    if (-not (($env:Path.Split(";") | ForEach-Object { $_.TrimEnd("\").ToLowerInvariant() }) -contains $NormalizedInstall)) {
        $env:Path = "$InstallDir;$env:Path"
    }

    Write-Host "Installed to $ExeDest"
    & $ExeDest version
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
