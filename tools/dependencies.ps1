#requires -Version 7.0
# Immutable NuGet pins are the independently verified values recorded in AGENTS.md.
# NuGet PackageBaseAddress: https://learn.microsoft.com/nuget/api/package-base-address-resource
Set-StrictMode -Version Latest

function Get-VerifiedFile {
    param([string]$Uri, [string]$Path, [string]$Algorithm, [string]$ExpectedHash)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        if ((Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash -ieq $ExpectedHash) {
            return
        }
        throw "Cached dependency hash mismatch: $Path. Remove this corrupted download and retry."
    }
    $partial = "$Path.download"
    try {
        Write-Host "Downloading official dependency: $Uri"
        Invoke-WebRequest -Uri $Uri -OutFile $partial -MaximumRetryCount 2 -RetryIntervalSec 2
        $actual = (Get-FileHash -LiteralPath $partial -Algorithm $Algorithm).Hash
        if ($actual -ine $ExpectedHash) {
            throw "$Algorithm mismatch for $Uri. Expected $ExpectedHash; received $actual."
        }
        Move-Item -LiteralPath $partial -Destination $Path
    } finally {
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
    }
}

function Assert-FileHash {
    param([string]$Path, [string]$ExpectedHash)
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing dependency: $Path" }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $ExpectedHash) {
        throw "Official DLL SHA-256 mismatch: $Path"
    }
}

function Resolve-OfficialDependencies {
    param([string]$RepositoryRoot)
    $root = Join-Path $RepositoryRoot 'target/dependencies'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $packages = @(
        @{
            Id = 'Microsoft.Direct3D.D3D12'; Version = '1.620.2'
            Sha256 = '70489669c2bbeaf318b62d72b0ac3e753d521387bfc848c9763791c4e920bfcc'
        },
        @{
            Id = 'Microsoft.Direct3D.DirectStorage'; Version = '1.4.0'
            Sha256 = '0838e7f71b14acfbd1ac7ecc5e943f6c95e4f4e679e8a67f8ff6e7c102414321'
        }
    )
    $index = Invoke-RestMethod 'https://api.nuget.org/v3/index.json'
    $base = @($index.resources | Where-Object { $_.'@type' -eq 'PackageBaseAddress/3.0.0' })[0].'@id'
    $baseUri = [Uri]$base
    if ($baseUri.Scheme -ne 'https' -or $baseUri.Host -notmatch '(^|\.)nuget\.org$') {
        throw "Unexpected official NuGet package resource: $base"
    }
    $resolved = @{}
    foreach ($package in $packages) {
        $id = $package.Id.ToLowerInvariant()
        $filename = "$id.$($package.Version).nupkg"
        $archive = Join-Path $root $filename
        $uri = "$($base.TrimEnd('/'))/$id/$($package.Version)/$filename"
        Get-VerifiedFile $uri $archive SHA256 $package.Sha256
        $destination = Join-Path $root "$($package.Id).$($package.Version)"
        # Extraction is regenerated from the verified archive, never trusted from an old build.
        if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Recurse -Force }
        [IO.Compression.ZipFile]::ExtractToDirectory($archive, $destination)
        $resolved[$package.Id] = $destination
    }
    $agility = $resolved['Microsoft.Direct3D.D3D12']
    $storage = $resolved['Microsoft.Direct3D.DirectStorage']
    Assert-FileHash (Join-Path $agility 'build/native/bin/x64/D3D12Core.dll') '70a6d47d335b4a15180544c01a35b84474522a369dc582d85fe057313a3aeaa0'
    Assert-FileHash (Join-Path $agility 'build/native/bin/x64/d3d12SDKLayers.dll') '3140822f550003d322b0a0681e0c40af7364c561296a1d7eeb96b3258c9cd32d'
    Assert-FileHash (Join-Path $storage 'native/bin/x64/dstorage.dll') '7f8d110fff4aaba15ba50135daf0584faa098942dc24f5853abfc66bd617e19d'
    Assert-FileHash (Join-Path $storage 'native/bin/x64/dstoragecore.dll') '7a5d3c9b5dee9ac9ac10af6761f5bb46b498f57c45b87bfa50aaf95210490cd8'

    # This pinned SDK publishes signed effect runtimes, not the tooling required
    # to rebuild their embedded shader permutations. Distribute the unmodified
    # official desktop loader/upscaler; compile our bridge against its public API.
    $ffxRevision = '7539ae8b6568ad29ed78a753404351daf3b5cca7'
    $ffx = Join-Path $root "FidelityFX-$ffxRevision"
    New-Item -ItemType Directory -Path $ffx -Force | Out-Null
    $ffxFiles = @{
        'amd_fidelityfx_loader_dx12.dll' = 'e2191d3c0828be45eb8affd4e3ec0378f2293adc345b772a7170edcf3b021ecb'
        'amd_fidelityfx_upscaler_dx12.dll' = 'aad4fccccb29084a655f9a4f9f613bd22c8c03fb4a0f8840148cc6543b4ccace'
    }
    foreach ($name in $ffxFiles.Keys) {
        $path = Join-Path $ffx $name
        Get-VerifiedFile "https://raw.githubusercontent.com/GPUOpen-LibrariesAndSDKs/FidelityFX-SDK/$ffxRevision/Kits/FidelityFX/signedbin/$name" $path SHA256 $ffxFiles[$name]
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate -or
            $signature.SignerCertificate.Subject -notmatch '(^|,\s*)CN=Advanced Micro Devices(,|$)') {
            throw "Official AMD Authenticode signature validation failed: $name ($($signature.Status))"
        }
    }

    # WinHTTP supplies HTTP and WebSockets. Only zlib is needed for HC gzip support;
    # read its commit and archive SHA-512 from the pinned official upstream manifest.
    $pinsPath = Join-Path $RepositoryRoot 'reference/sdk/libHttpClient/Build/vcpkg/ports/libhttpclient-deps/deps.cmake'
    $pins = Get-Content -LiteralPath $pinsPath -Raw
    $values = @{}
    foreach ($key in @('REPO', 'REF', 'SHA512', 'LICENSE')) {
        $match = [regex]::Match($pins, "set\(HC_DEP_zlib_$key\s+([^\s)]+)\)")
        if (!$match.Success) { throw "Missing upstream zlib $key pin in $pinsPath" }
        $values[$key] = $match.Groups[1].Value
    }
    if ($values.REPO -ne 'madler/zlib' -or $values.REF -notmatch '^[0-9a-f]{40}$' -or
        $values.SHA512 -notmatch '^[0-9a-f]{128}$' -or $values.LICENSE -ne 'LICENSE') {
        throw 'Invalid official zlib dependency pins'
    }
    $zlibArchive = Join-Path $root "zlib-$($values.REF).tar.gz"
    Get-VerifiedFile "https://github.com/$($values.REPO)/archive/$($values.REF).tar.gz" $zlibArchive SHA512 $values.SHA512
    $zlibDir = Join-Path $root "zlib-$($values.REF)"
    if (Test-Path -LiteralPath $zlibDir) { Remove-Item -LiteralPath $zlibDir -Recurse -Force }
    New-Item -ItemType Directory -Path $zlibDir | Out-Null
    & tar -xzf $zlibArchive -C $zlibDir --strip-components=1
    if ($LASTEXITCODE -ne 0) { throw "zlib extraction failed: $LASTEXITCODE" }
    foreach ($required in @('zlib.h', $values.LICENSE)) {
        if (!(Test-Path -LiteralPath (Join-Path $zlibDir $required))) { throw "Missing zlib file: $required" }
    }
    return @{ Agility = $agility; DirectStorage = $storage; FidelityFX = $ffx; Zlib = $zlibDir }
}
