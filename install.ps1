# Installs kb, the SlateKB CLI, for Windows (amd64/arm64).
# Usage: irm https://raw.githubusercontent.com/slatekb/cli/main/install.ps1 | iex
$ErrorActionPreference = "Stop"

function Get-TargetArch {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($arch) {
        "x64"   { return "amd64" }
        "arm64" { return "arm64" }
        default { throw "Unsupported Windows architecture: $arch" }
    }
}

$arch = Get-TargetArch
if ($env:SLATEKB_RELEASES_URL) {
    $base = $env:SLATEKB_RELEASES_URL.TrimEnd("/")
} elseif ($env:SLATEKB_VERSION) {
    $tag = $env:SLATEKB_VERSION
    if (-not $tag.StartsWith("v")) { $tag = "v$tag" }
    $base = "https://github.com/slatekb/cli/releases/download/$tag"
} else {
    $base = "https://github.com/slatekb/cli/releases/latest/download"
}

$installDir = if ($env:SLATEKB_INSTALL_DIR) { $env:SLATEKB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "slatekb\bin" }
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("slatekb-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $sumsPath = Join-Path $tmp "checksums.txt"
    Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile $sumsPath

    $suffix = "_windows_$arch.zip"
    $matches = @()
    foreach ($line in Get-Content $sumsPath) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(kb_[^\s]+)$') {
            $sha = $Matches[1].ToLowerInvariant()
            $file = $Matches[2]
            if ($file.EndsWith($suffix)) {
                $matches += ,@($sha, $file)
            }
        }
    }
    if ($matches.Count -ne 1) {
        throw "checksums.txt does not list a single release for windows_$arch"
    }

    $want = $matches[0][0]
    $file = $matches[0][1]
    $version = $file.Substring(3, $file.Length - 3 - $suffix.Length)
    Write-Host "Installing kb $version (windows_$arch)"

    $zipPath = Join-Path $tmp $file
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$file" -OutFile $zipPath

    $got = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    if ($got -ne $want) {
        throw "Checksum mismatch for $file (expected $want, got $got); nothing was installed"
    }

    $extractDir = Join-Path $tmp "extract"
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $exeSrc = Join-Path $extractDir "kb.exe"
    if (-not (Test-Path $exeSrc)) {
        throw "$file does not hold kb.exe"
    }

    $ran = (& $exeSrc version).Trim()
    if (-not ($ran -eq "kb $version" -or $ran.StartsWith("kb $version "))) {
        throw "The downloaded binary reports '$ran', not kb $version"
    }

    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    $dest = Join-Path $installDir "kb.exe"
    Copy-Item -Path $exeSrc -Destination $dest -Force

    & $dest version
    Write-Host "Installed to $dest"
    if (-not ($env:PATH -split ";" | Where-Object { $_ -eq $installDir })) {
        Write-Host "Add to PATH: [Environment]::SetEnvironmentVariable('Path', `$env:Path + ';$installDir', 'User')"
    }
    Write-Host "Next: kb login"
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
