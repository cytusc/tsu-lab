[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseBinary,
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [switch]$SkipChecksums
)

$ErrorActionPreference = 'Stop'
try {
    $root = Split-Path -Parent $PSScriptRoot
    $manifest = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw
    if ($manifest -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        throw 'Cannot read the package version from Cargo.toml.'
    }
    $version = $Matches[1]
    $binary = Get-Item -LiteralPath $ReleaseBinary
    if ($binary.Name -ne 'tsu-lab.exe' -or $binary.Directory.Name -ne 'release') {
        throw 'Supply the tsu-lab.exe path from the current Cargo Release build.'
    }
    $image = [IO.BinaryReader]::new([IO.File]::OpenRead($binary.FullName))
    try {
        if ($image.ReadUInt16() -ne 0x5a4d) { throw 'Expected a Windows executable.' }
        $image.BaseStream.Position = 0x3c
        $image.BaseStream.Position = $image.ReadUInt32()
        if ($image.ReadUInt32() -ne 0x4550 -or $image.ReadUInt16() -ne 0x8664) {
            throw 'Expected a Windows x64 executable.'
        }
    } finally {
        $image.Dispose()
    }
    $reportedVersion = & $binary.FullName --version
    if ($LASTEXITCODE -ne 0 -or $reportedVersion -ne "tsu-lab $version (Rust)") {
        throw 'The executable version does not match Cargo.toml.'
    }

    $files = @('example.toml', 'README.md', 'TESTING.md', 'LICENSE', 'NOTICE', 'protocol-capabilities.md')
    foreach ($file in $files) {
        if (!(Test-Path -LiteralPath (Join-Path $root $file) -PathType Leaf)) {
            throw "Missing package input $file."
        }
    }
    $out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    $name = "tsu-lab-$version-windows-x64"
    $folder = Join-Path $out $name
    $zip = "$folder.zip"
    if ((Test-Path -LiteralPath $folder) -or (Test-Path -LiteralPath $zip)) {
        throw 'The package path already exists. Choose another output directory.'
    }
    [void](New-Item -ItemType Directory -Path $folder)
    Copy-Item -LiteralPath $binary.FullName -Destination $folder
    foreach ($file in $files) {
        Copy-Item -LiteralPath (Join-Path $root $file) -Destination $folder
    }
    $dependencyLicense = 'LICENSE-meow-proxy'
    Copy-Item -LiteralPath (Join-Path $root 'vendor/meow-proxy-0.33.3/LICENSE') -Destination (Join-Path $folder $dependencyLicense)
    if (!$SkipChecksums) {
        $sums = foreach ($file in (@('tsu-lab.exe', $dependencyLicense) + $files)) {
            $checksum = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $folder $file)
            "{0}  {1}" -f $checksum.Hash.ToLowerInvariant(), $file
        }
        [IO.File]::WriteAllText((Join-Path $folder 'SHA256SUMS'), ($sums -join "`n") + "`n", [Text.Encoding]::ASCII)
    } else {
        Write-Warning 'SHA256SUMS omitted. This package has not passed checksum acceptance.'
    }
    Compress-Archive -LiteralPath $folder -DestinationPath $zip
    Write-Output $folder
    Write-Output $zip
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
