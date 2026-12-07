# Install the latest mbnc release on Windows. In PowerShell:
#   irm https://github.com/__GITHUB_REPO__/releases/latest/download/install.ps1 | iex
#
# Installs mbnc.exe and mbnc-cli.exe into %LOCALAPPDATA%\Programs\mbnc and
# adds that folder to your PATH. Set $env:MBNC_VERSION (e.g. v0.2.0) to pick
# a release.
$ErrorActionPreference = 'Stop'

$repo = if ($env:MBNC_REPO) { $env:MBNC_REPO } else { '__GITHUB_REPO__' }
$version = if ($env:MBNC_VERSION) { $env:MBNC_VERSION } else { 'latest' }
$target = 'x86_64-pc-windows-msvc'
$archive = "mbnc-$target.zip"
$base = if ($version -eq 'latest') {
    "https://github.com/$repo/releases/latest/download"
} else {
    "https://github.com/$repo/releases/download/$version"
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("mbnc-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Downloading $archive ..."
    Invoke-WebRequest "$base/$archive" -OutFile "$tmp\$archive" -UseBasicParsing
    Invoke-WebRequest "$base/$archive.sha256" -OutFile "$tmp\$archive.sha256" -UseBasicParsing
    $want = (Get-Content "$tmp\$archive.sha256" -Raw).Split(' ')[0].Trim().ToLower()
    $got = (Get-FileHash "$tmp\$archive" -Algorithm SHA256).Hash.ToLower()
    if ($want -ne $got) { throw "checksum mismatch for $archive" }

    Expand-Archive "$tmp\$archive" -DestinationPath $tmp
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\mbnc'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item "$tmp\mbnc-$target\*.exe" $dir -Force
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not ($userPath -split ';' | Where-Object { $_ -eq $dir })) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$dir", 'User')
    $env:Path = "$env:Path;$dir"
    Write-Host "Added $dir to your PATH (new terminals will see it)."
}
Write-Host "Installed $(& "$dir\mbnc.exe" --version) to $dir."
Write-Host ""
Write-Host "Next:"
Write-Host "  To try it:   mbnc setup     then   mbnc"
Write-Host "  To run it as a Windows service (starts at boot), in a terminal opened"
Write-Host "  with 'Run as administrator':"
Write-Host "    mbnc setup     and choose 'This whole machine'"
Write-Host "  Then:        mbnc info     shows how to connect your MUD client"
