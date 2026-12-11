# Installs kensa on Windows.
#
#   irm https://raw.githubusercontent.com/an2743055-coder/kensa/main/install.ps1 | iex
#   .\install.ps1                 # from a clone: builds this checkout if Go is installed
#
# Options (also as environment variables, which is how to pass them to `| iex`):
#   -Version vX.Y.Z   KENSA_VERSION      release to download (default: the latest)
#   -InstallDir DIR   KENSA_INSTALL_DIR  where to put kensa.exe
#                                        (default: %LOCALAPPDATA%\Programs\kensa)
#   -Download                            download a release even inside a clone
#   -NoPath           KENSA_NO_PATH=1    do not add the folder to your user PATH
#
# A downloaded binary is checked against the release's checksums.txt before
# it is installed. Works in Windows PowerShell 5.1 and PowerShell 7.
param(
    [string]$Version = $env:KENSA_VERSION,
    [string]$InstallDir = $env:KENSA_INSTALL_DIR,
    [switch]$Download,
    [switch]$NoPath = ($env:KENSA_NO_PATH -eq '1')
)

$ErrorActionPreference = 'Stop'
$repo = 'an2743055-coder/kensa'
if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\kensa' }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$target = Join-Path $InstallDir 'kensa.exe'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('kensa-' + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $src = $PSScriptRoot
    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $Download -and -not $Version -and $src -and (Test-Path (Join-Path $src 'cmd\kensa')) -and $go) {
        # Inside a clone with Go: build that source.
        $v = (& git -C $src describe --tags --always --dirty 2>$null)
        if (-not $v) { $v = 'v0.0.0-dev' }
        Write-Host "kensa: building $v from $src"
        Push-Location $src
        try {
            $env:CGO_ENABLED = '0'
            & go build -trimpath -ldflags "-s -w -X github.com/$repo/internal/report.Version=$v" -o (Join-Path $tmp 'kensa.exe') ./cmd/kensa
            if ($LASTEXITCODE -ne 0) { throw "go build failed" }
        } finally { Pop-Location }
    } else {
        $arch = 'amd64'
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { $arch = 'arm64' }
        $asset = "kensa_windows_$arch.exe"
        if ($Version) { $base = "https://github.com/$repo/releases/download/$Version" }
        else { $base = "https://github.com/$repo/releases/latest/download" }
        $label = $Version
        if (-not $label) { $label = 'latest' }
        Write-Host "kensa: downloading $asset ($label)"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $old = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue' # the progress bar makes downloads slow in 5.1
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile (Join-Path $tmp $asset)
            Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile (Join-Path $tmp 'checksums.txt')
        } finally { $ProgressPreference = $old }

        $want = $null
        foreach ($line in Get-Content (Join-Path $tmp 'checksums.txt')) {
            $parts = $line -split '\s+'
            if ($parts.Count -ge 2 -and $parts[1].TrimStart('*') -eq $asset) { $want = $parts[0].ToLower() }
        }
        if (-not $want) { throw "$asset is not in checksums.txt" }
        $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
        if ($got -ne $want) { throw "checksum mismatch for $asset (got $got, want $want)" }
        Move-Item -Force (Join-Path $tmp $asset) (Join-Path $tmp 'kensa.exe')
    }

    Move-Item -Force (Join-Path $tmp 'kensa.exe') $target
    $installed = (& $target version)
    Write-Host "kensa: installed $installed to $target"

    if (-not $NoPath) {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $entries = @()
        if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ } }
        if ($entries -notcontains $InstallDir) {
            [Environment]::SetEnvironmentVariable('Path', (($entries + $InstallDir) -join ';'), 'User')
            Write-Host "kensa: added $InstallDir to your user PATH; open a new terminal to use 'kensa'"
        }
        if (($env:Path -split ';') -notcontains $InstallDir) { $env:Path = "$env:Path;$InstallDir" }
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
