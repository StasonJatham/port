$ErrorActionPreference = 'Stop'

$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
$target = switch ($architecture) {
    'AMD64' { 'x86_64-pc-windows-msvc' }
    'x86' { 'i686-pc-windows-msvc' }
    default { throw "No port release for Windows $architecture" }
}
$folder = Join-Path $env:LOCALAPPDATA 'Programs\port'
$stage = Join-Path $folder ('.port-install-' + [guid]::NewGuid().ToString('N'))
$destination = Join-Path $folder 'port.exe'
$download = Join-Path $stage 'port.exe'
$url = "https://github.com/StasonJatham/port/releases/latest/download/port-$target.exe"

New-Item -ItemType Directory -Force -Path $stage | Out-Null
try {
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $download
    $expected = (Invoke-RestMethod -UseBasicParsing -Uri "$url.sha256").Trim()
    if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne $expected) {
        throw 'The port download failed SHA-256 verification'
    }
    & $download --version
    if ($LASTEXITCODE -ne 0) { throw 'The downloaded port binary could not run' }
    if ([IO.File]::Exists($destination)) {
        [IO.File]::Replace($download, $destination, (Join-Path $stage 'previous.exe'))
    } else {
        [IO.File]::Move($download, $destination)
    }
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$userEntries = @($userPath -split ';' | Where-Object { $_ -and $_ -ne $folder })
$newPath = (@($folder) + $userEntries) -join ';'
if ($newPath -ne $userPath) {
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
}
$sessionEntries = @($env:Path -split ';' | Where-Object { $_ -and $_ -ne $folder })
$env:Path = (@($folder) + $sessionEntries) -join ';'
Write-Output "Installed $destination"
