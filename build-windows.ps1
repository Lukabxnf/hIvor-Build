#requires -Version 7.0
param(
    [string]$GameDir = '',
    [switch]$RunSelfTest,
    [switch]$Warp,
    [switch]$Install,
    [ValidateSet('MSVC', 'ClangCL')]
    [string]$Toolchain = 'MSVC',
    [string]$SdkRoot = '',
    [string]$CrtDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (![OperatingSystem]::IsWindows() -or ![Environment]::Is64BitProcess) {
    throw 'Build requires Windows x64 and 64-bit PowerShell 7.'
}
if ($Install -and (!$GameDir -or !(Test-Path -LiteralPath $GameDir -PathType Container))) {
    throw '-Install requires an existing -GameDir. The normal build does not modify an installation.'
}
if ($CrtDirectory -and !(Test-Path -LiteralPath $CrtDirectory -PathType Container)) {
    throw "CRT source directory does not exist: $CrtDirectory"
}
if ($CrtDirectory) { $CrtDirectory = (Resolve-Path -LiteralPath $CrtDirectory).ProviderPath }
if ($Toolchain -eq 'ClangCL') {
    if (!$SdkRoot -or !(Test-Path -LiteralPath $SdkRoot -PathType Container)) {
        throw '-Toolchain ClangCL requires -SdkRoot pointing to the xwin SDK/CRT root.'
    }
    $SdkRoot = (Resolve-Path -LiteralPath $SdkRoot).ProviderPath
}
foreach ($program in @('git', 'cargo', 'rustup', 'cmake', 'tar')) {
    if (!(Get-Command $program -ErrorAction SilentlyContinue)) { throw "Required build tool not found: $program" }
}
$pythonCommand = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (!$pythonCommand) { throw 'Python x64 executable not found: python.exe' }
$pythonExecutable = $pythonCommand.Source
$pythonProbe = & $pythonExecutable -c 'import struct,sys; print("PYTHON_X64_OK" if struct.calcsize("P") == 8 and sys.version_info >= (3,12) else "INVALID_PYTHON")'
if ($LASTEXITCODE -ne 0 -or $pythonProbe -ne 'PYTHON_X64_OK') {
    throw "Python must be an executable x64 Python 3.12 or newer: $pythonExecutable"
}

function Invoke-Native {
    param([string]$Program, [string[]]$Arguments)
    if ($Program -eq 'python') { $Program = $pythonExecutable }
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

function Copy-License {
    param([string]$Source, [string]$Family, [string]$Name = '')
    if (!(Test-Path -LiteralPath $Source -PathType Leaf)) { throw "Missing license text: $Source" }
    $folder = Join-Path $stage "licenses/$Family"
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    if (!$Name) { $Name = Split-Path $Source -Leaf }
    Copy-Item -LiteralPath $Source -Destination (Join-Path $folder $Name) -Force
}

$previousFlags = $env:RUSTFLAGS
$previousRestore = $env:HC_SKIP_VCPKG_RESTORE
$previousAgility = $env:GTA_AGILITY_SDK_DIR
$previousStorage = $env:GTA_DIRECTSTORAGE_SDK_DIR
$previousToolchainEnvironment = @{}
foreach ($name in @('CC', 'CXX', 'AR', 'INCLUDE', 'LIB',
                   'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER', 'CARGO_ENCODED_RUSTFLAGS')) {
    $previousToolchainEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
Push-Location $PSScriptRoot
try {
    # Baseline x86-64 code generation is valid on Broadwell. Runtime-dispatched
    # SIMD in the upstream SDKs retains its own documented CPU feature checks.
    $env:RUSTFLAGS = '-D warnings -C target-cpu=x86-64'
    $env:CARGO_ENCODED_RUSTFLAGS = $null
    $env:HC_SKIP_VCPKG_RESTORE = '1'
    $target = Join-Path $PSScriptRoot 'target'
    $release = Join-Path $target 'x86_64-pc-windows-msvc/release'
    $stage = Join-Path $PSScriptRoot 'dist/stage'
    $clangCmakeArguments = @()
    if ($Toolchain -eq 'ClangCL') {
        $sdk = $SdkRoot
        $includeDirectories = @('crt/include', 'sdk/include/ucrt', 'sdk/include/um',
                                'sdk/include/shared', 'sdk/include/winrt') |
            ForEach-Object { Join-Path $sdk $_ }
        $libraryDirectories = @('crt/lib/x86_64', 'sdk/lib/um/x86_64', 'sdk/lib/ucrt/x86_64') |
            ForEach-Object { Join-Path $sdk $_ }
        foreach ($directory in @($includeDirectories) + @($libraryDirectories)) {
            if (!(Test-Path -LiteralPath $directory -PathType Container)) {
                throw "Incomplete Windows x64 SDK/CRT layout: $directory"
            }
        }
        $llvmTools = @{}
        foreach ($name in @('clang-cl', 'lld-link', 'ninja')) {
            # Prefer the actual executable over shell wrappers or aliases.
            $command = Get-Command "$name.exe" -CommandType Application -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if (!$command) { throw "Required ClangCL build tool not found on PATH: $name.exe" }
            $llvmTools[$name] = $command.Source
        }
        $env:CC = $llvmTools['clang-cl']
        $env:CXX = $llvmTools['clang-cl']
        $env:INCLUDE = $includeDirectories -join ';'
        $env:LIB = $libraryDirectories -join ';'
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $llvmTools['lld-link']
        # RUSTFLAGS overrides cargo-config flags. Supply explicit native search
        # paths too; encoded arguments preserve SDK paths containing spaces.
        $rustArguments = @('-D', 'warnings', '-C', 'target-cpu=x86-64')
        $rustArguments += @($libraryDirectories | ForEach-Object { "-Lnative=$_" })
        $env:CARGO_ENCODED_RUSTFLAGS = $rustArguments -join [char]0x1f
        $clangCmakeArguments = @('-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_TRY_COMPILE_CONFIGURATION=Release',
            "-DCMAKE_MAKE_PROGRAM:FILEPATH=$($llvmTools['ninja'].Replace('\', '/'))",
            "-DCMAKE_C_COMPILER:FILEPATH=$($llvmTools['clang-cl'].Replace('\', '/'))",
            "-DCMAKE_CXX_COMPILER:FILEPATH=$($llvmTools['clang-cl'].Replace('\', '/'))",
            "-DCMAKE_LINKER:FILEPATH=$($llvmTools['lld-link'].Replace('\', '/'))")
        foreach ($entry in @(@{Name='llvm-rc'; Variable='CMAKE_RC_COMPILER'},
                             @{Name='llvm-lib'; Variable='CMAKE_AR'},
                             @{Name='llvm-mt'; Variable='CMAKE_MT'})) {
            $command = Get-Command "$($entry.Name).exe" -CommandType Application -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($command) {
                $clangCmakeArguments += "-D$($entry.Variable):FILEPATH=$($command.Source.Replace('\', '/'))"
                if ($entry.Name -eq 'llvm-lib') { $env:AR = $command.Source }
            }
        }
        Write-Host "Building with ClangCL/Ninja and Windows x64 SDK/CRT: $sdk"
    }
    Invoke-Native python @('tools/prepare_build.py', '--vendor-only')
    Invoke-Native python @('tools/verify_package.py', '--source-only')
    Invoke-Native python @('-B', '-m', 'unittest', 'discover', '-s', 'tools', '-p', 'test_*.py', '-v')
    Invoke-Native rustc @('+1.98.1', '-Vv')

    . (Join-Path $PSScriptRoot 'tools/dependencies.ps1')
    $dependencies = Resolve-OfficialDependencies $PSScriptRoot
    $env:GTA_AGILITY_SDK_DIR = $dependencies.Agility
    $env:GTA_DIRECTSTORAGE_SDK_DIR = $dependencies.DirectStorage

    Write-Host 'Building official libHttpClient: WinHTTP, WebSockets, XAsync and gzip.'
    $hcSource = Join-Path $PSScriptRoot 'reference/sdk/libHttpClient/Build/libHttpClient.Win32.CMake'
    $hcBuild = Join-Path $target 'libhttpclient-build'
    $hcGeneratorArguments = @('-G', 'Visual Studio 17 2022', '-A', 'x64')
    if ($Toolchain -eq 'ClangCL') {
        $hcOutput = (Join-Path $hcBuild 'Release').Replace('\', '/')
        $hcGeneratorArguments = $clangCmakeArguments + @("-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE:PATH=$hcOutput")
    }
    Invoke-Native cmake (@('-S', $hcSource, '-B', $hcBuild) + $hcGeneratorArguments + @(
        '-DHC_SKIP_VCPKG_RESTORE=ON', '-DBUILD_SHARED_LIBS=ON', '-DHC_NOZLIB=OFF',
        "-DHC_ZLIB_SOURCE_DIR=$($dependencies.Zlib)", '-DHC_NOWEBSOCKETS=OFF', '-DHC_NOASYNC=OFF',
        '-DHC_ENABLE_WEBSOCKET_COMPRESSION=OFF'))
    Invoke-Native cmake @('--build', $hcBuild, '--config', 'Release', '--target', 'libHttpClient', '--parallel')
    $httpDll = Join-Path $hcBuild 'Release/libHttpClient.dll'
    if (!(Test-Path -LiteralPath $httpDll -PathType Leaf)) { throw 'Release/libHttpClient.dll was not produced.' }

    Write-Host 'Building the independent GDK-name HTTP export bridge.'
    $httpBridgeSource = Join-Path $PSScriptRoot 'native/gdk_http_bridge'
    $httpBridgeBuild = Join-Path $target 'gdk-http-bridge'
    $httpBridgeGeneratorArguments = @('-G', 'Visual Studio 17 2022', '-A', 'x64')
    if ($Toolchain -eq 'ClangCL') {
        $httpBridgeOutput = (Join-Path $httpBridgeBuild 'Release').Replace('\', '/')
        $httpBridgeGeneratorArguments = $clangCmakeArguments + @("-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE:PATH=$httpBridgeOutput")
    }
    Invoke-Native cmake (@('-S', $httpBridgeSource, '-B', $httpBridgeBuild) + $httpBridgeGeneratorArguments)
    Invoke-Native cmake @('--build', $httpBridgeBuild, '--config', 'Release', '--target', 'hivor_http_gdk')
    $httpBridgeDll = Join-Path $httpBridgeBuild 'Release/libHttpClient.GDK.dll'
    if (!(Test-Path -LiteralPath $httpBridgeDll -PathType Leaf)) { throw 'GDK-name HTTP bridge was not produced.' }

    # XMem allocation adapter is not distributable as an engine replacement yet:
    # only 4/12 entry points are implemented and the Xbox physical/graphics
    # memory contract remains unverified. Keep it out of the game's stage.
    Write-Host 'Validating XMem allocation hooks and desktop default heap, independent of game launch.'
    $xmBuild = Join-Path $target 'xmem-bridge'
    $xmSource = Join-Path $PSScriptRoot 'native/xmem_bridge'
    $xmArgs = @('-G', 'Visual Studio 17 2022', '-A', 'x64')
    if ($Toolchain -eq 'ClangCL') {
        $xmOutput = (Join-Path $xmBuild 'Release').Replace('\', '/')
        $xmArgs = $clangCmakeArguments + @("-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE:PATH=$xmOutput")
    }
    Invoke-Native cmake (@('-S', $xmSource, '-B', $xmBuild) + $xmArgs)
    Invoke-Native cmake @('--build', $xmBuild, '--config', 'Release', '--target',
        'hivor_xmem', 'hivor_xmem_hooks_test', 'hivor_xmem_defaults_test')
    $xmDll = Join-Path $xmBuild 'Release/xmem.dll'
    if (!(Test-Path -LiteralPath $xmDll -PathType Leaf)) { throw 'XMem native test DLL was not produced.' }
    Invoke-Native (Join-Path $xmBuild 'Release/hivor_xmem_hooks_test.exe') @($xmDll)
    Invoke-Native (Join-Path $xmBuild 'Release/hivor_xmem_defaults_test.exe') @($xmDll)

    Write-Host 'Testing and building Rust plus native C++ SDK integration in Windows x64 Release.'
    Invoke-Native cargo @('+1.98.1', 'test', '--locked', '--offline', '--release', '--all-targets', '--target', 'x86_64-pc-windows-msvc', '--target-dir', $target)
    Invoke-Native cargo @('+1.98.1', 'build', '--locked', '--offline', '--release', '--target', 'x86_64-pc-windows-msvc', '--target-dir', $target)
    Invoke-Native git @('diff', '--exit-code', '--', 'Cargo.lock', 'reference/sdk')

    # Only this generated staging directory is replaced. Never copy DLLs from a
    # game installation, an arbitrary PATH location or a recursive first match.
    if (Test-Path -LiteralPath $stage) {
        if ((Get-Item -LiteralPath $stage).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Staging directory must not be a reparse point: $stage"
        }
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
    New-Item -ItemType Directory -Path (Join-Path $stage 'D3D12') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $release 'hivorbuild.exe') -Destination $stage
    Copy-Item -LiteralPath $httpDll -Destination (Join-Path $stage 'libHttpClient.dll')
    Copy-Item -LiteralPath $httpBridgeDll -Destination (Join-Path $stage 'libHttpClient.GDK.dll')
    Copy-Item -LiteralPath (Join-Path $dependencies.Agility 'build/native/bin/x64/D3D12Core.dll') -Destination (Join-Path $stage 'D3D12')
    foreach ($name in @('dstorage.dll', 'dstoragecore.dll')) {
        Copy-Item -LiteralPath (Join-Path $dependencies.DirectStorage "native/bin/x64/$name") -Destination $stage
    }
    foreach ($name in @('amd_fidelityfx_loader_dx12.dll', 'amd_fidelityfx_upscaler_dx12.dll')) {
        Copy-Item -LiteralPath (Join-Path $dependencies.FidelityFX $name) -Destination $stage
    }
    foreach ($name in @('LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.txt')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $stage
    }

    Copy-License 'reference/sdk/DirectX-Headers/LICENSE' 'DirectX-Headers'
    Copy-License 'reference/sdk/DirectXTex/LICENSE' 'DirectXTex'
    Copy-License 'reference/sdk/DirectXMath/LICENSE' 'DirectXMath'
    Copy-License 'reference/sdk/D3D12MemoryAllocator/LICENSE.txt' 'D3D12MemoryAllocator'
    Copy-License 'reference/sdk/DirectStorage/LICENSE-CODE.txt' 'DirectStorage' 'LICENSE-CODE.txt'
    Copy-License 'reference/sdk/libHttpClient/LICENSE.md' 'libHttpClient'
    Copy-License 'reference/sdk/FidelityFX/LICENSE-UPSTREAM.md' 'FidelityFX'
    Copy-License 'reference/sdk/FidelityFX/3rdpartynotice.md' 'FidelityFX' '3rdpartynotice.md'
    Copy-License (Join-Path $dependencies.Zlib 'LICENSE') 'zlib'
    foreach ($entry in @(@{Path=$dependencies.Agility; Family='Agility'}, @{Path=$dependencies.DirectStorage; Family='DirectStorage'})) {
        $licenses = @(Get-ChildItem -LiteralPath $entry.Path -File | Where-Object { $_.Name -match '^LICENSE' })
        if ($licenses.Count -eq 0) { throw "Missing redistributable license in $($entry.Path)" }
        foreach ($license in $licenses) { Copy-License $license.FullName $entry.Family }
    }
    $metadataText = & cargo +1.98.1 metadata --locked --offline --format-version 1
    if ($LASTEXITCODE -ne 0) { throw 'Cargo license metadata collection failed.' }
    $metadata = $metadataText | ConvertFrom-Json
    foreach ($package in $metadata.packages) {
        if (!$package.source) { continue }
        $folder = Split-Path $package.manifest_path -Parent
        $licenses = @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Name -match '^(LICENSE|COPYING)([-_.].*)?$' })
        if ($licenses.Count -eq 0) { throw "No license texts for Rust dependency $($package.name)" }
        foreach ($license in $licenses) {
            Copy-License $license.FullName "Rust/$($package.name)-$($package.version)"
        }
    }

    # Ship only imported release CRT DLLs, including transitive imports. CI uses
    # the VS2022 redist by default; an explicit local source has the same import,
    # x64 PE and Microsoft signature checks. Debug runtimes are never copied.
    $crtSourceDirectory = $null
    if ($CrtDirectory) { $crtSourceDirectory = (Resolve-Path -LiteralPath $CrtDirectory).ProviderPath }
    while ($true) {
        $neededText = & $pythonExecutable tools/verify_package.py --stage $stage --needed-crt
        if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect runtime dependencies.' }
        $needed = @($neededText | ConvertFrom-Json)
        if ($needed.Count -eq 0) { break }
        if (!$crtSourceDirectory) {
            $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
            if (!(Test-Path -LiteralPath $vswhere -PathType Leaf)) {
                throw 'Visual Studio redistributable locator not found. Supply -CrtDirectory for the required signed Microsoft release CRT DLLs.'
            }
            $visualStudio = & $vswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
            if ($LASTEXITCODE -ne 0 -or !$visualStudio) { throw 'Visual Studio 2022 x64 redistributable installation not found.' }
            $candidates = @(Get-ChildItem -LiteralPath (Join-Path $visualStudio 'VC/Redist/MSVC') -Recurse -Directory -Filter 'Microsoft.VC143.CRT' |
                Where-Object { $_.Parent.Name -eq 'x64' -and $_.FullName -notmatch 'debug_nonredist' } |
                Sort-Object { [version](Get-Item (Join-Path $_.FullName 'vcruntime140.dll')).VersionInfo.ProductVersion } -Descending)
            if ($candidates.Count -eq 0) { throw 'Official x64 Microsoft.VC143.CRT directory not found.' }
            $crtSourceDirectory = $candidates[0].FullName
        }
        foreach ($name in $needed) {
            $source = Join-Path $crtSourceDirectory $name
            if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw "Required CRT DLL absent from selected source: $name" }
            $signature = Get-AuthenticodeSignature -LiteralPath $source
            if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate -or
                $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
                throw "CRT redistributable signature verification failed: $source"
            }
            Copy-Item -LiteralPath $source -Destination $stage
        }
    }

    Invoke-Native python @('tools/verify_package.py', '--stage', $stage, '--write-checksums')
    Invoke-Native python @('tools/verify_package.py', '--stage', $stage, '--live-http')
    if ($RunSelfTest -or $Install) {
        $testArgs = @((Join-Path $stage 'hivorbuild.exe'), '--mode', 'self-test', '--no-debug-layer')
        if ($Warp) { $testArgs += '--warp' }
        # No game directory is passed: this test must use the newly staged DLLs.
        $selfTestStarted = Get-Date
        $previousTrace = $env:HIVORBUILD_TRACE
        try {
            if ($env:GITHUB_ACTIONS -eq 'true') { $env:HIVORBUILD_TRACE = '1' }
            Invoke-Native python (@('tools/run_windows_self_test.py') + $testArgs)
        } catch {
            $originalFailure = $_
            $crashEvents = @()
            # WER can arrive just after the process exits. Query only this test's
            # Application Error/WER events; no dumps or additional files are made.
            for ($attempt = 0; $attempt -lt 5; $attempt++) {
                try {
                    $crashEvents = @(Get-WinEvent -FilterHashtable @{
                        LogName = 'Application'; Id = @(1000, 1001); StartTime = $selfTestStarted
                    } -ErrorAction Stop | Where-Object { $_.Message -like '*HivorBuild*' })
                } catch {
                    # Missing logs, permissions or delayed event creation must
                    # never replace or suppress the original self-test failure.
                    $crashEvents = @()
                }
                if ($crashEvents.Count -gt 0) { break }
                if ($attempt -lt 4) { Start-Sleep -Seconds 1 }
            }
            if ($crashEvents.Count -gt 0) {
                foreach ($event in $crashEvents) {
                    Write-Host "Windows Application event $($event.Id) at $($event.TimeCreated):"
                    Write-Host $event.Message
                }
            } else {
                Write-Host 'No matching Application Error/WER event was available for the failed self-test.'
            }
            throw $originalFailure
        } finally {
            $env:HIVORBUILD_TRACE = $previousTrace
        }
        Invoke-Native python @('tools/verify_package.py', '--stage', $stage)
    }

    $zip = Join-Path $PSScriptRoot 'dist/Windows-x64.zip'
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
    Invoke-Native python @('tools/verify_package.py', '--stage', $stage, '--archive', $zip)
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  Windows-x64.zip" | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'dist/SHA256SUMS.txt') -Encoding ascii
    Write-Host "Validated development package: $zip ($((Get-Item -LiteralPath $zip).Length) bytes)"
    Write-Host 'Component tests do not establish original console ABI compatibility or playable game execution.'

    if ($Install) {
        foreach ($file in Get-ChildItem -LiteralPath $stage -Recurse -File) {
            $relative = [IO.Path]::GetRelativePath($stage, $file.FullName)
            $destination = Join-Path $GameDir $relative
            New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
            Copy-Item -LiteralPath $file.FullName -Destination $destination -Force
        }
        Write-Host "Installed the validated package in $GameDir"
    }
} finally {
    $env:RUSTFLAGS = $previousFlags
    $env:HC_SKIP_VCPKG_RESTORE = $previousRestore
    $env:GTA_AGILITY_SDK_DIR = $previousAgility
    $env:GTA_DIRECTSTORAGE_SDK_DIR = $previousStorage
    foreach ($name in $previousToolchainEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousToolchainEnvironment[$name], 'Process')
    }
    Pop-Location
}
