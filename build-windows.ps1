param(
    [string]$Python = "python",
    [string]$CMake = "cmake",
    [string]$Ninja = ""
)
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
& $Python tools/prepare_build.py
if ($LASTEXITCODE -ne 0) { throw "Dependency verification failed" }
& $Python tools/test_game_install.py
if ($LASTEXITCODE -ne 0) { throw "Game asset contract tests failed" }
& $Python tools/test_graphics_contract.py
if ($LASTEXITCODE -ne 0) { throw "Graphics menu contract tests failed" }
$env:DXC = (Resolve-Path 'target/official-sdk/compiler/dxc.exe').Path
$env:MINIXS_GIT_SHA = "429399a"
$env:LARP_DXC_JOBS = "2"
$env:CARGO_BUILD_JOBS = "4"
$env:HC_SKIP_VCPKG_RESTORE = "1"

$hc = "reference/sdk/libHttpClient/Build/libHttpClient.Win32.CMake"
$hcBuild = "target/libhttpclient-build"
$cmakeArgs = @("-S", $hc, "-B", $hcBuild, "-DHC_SKIP_VCPKG_RESTORE=1", "-DHC_NOZLIB=ON", "-DBUILD_SHARED_LIBS=ON")
if ($Ninja) {
    $cmakeArgs += @("-G", "Ninja", "-DCMAKE_MAKE_PROGRAM=$Ninja", "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release")
    if ($env:CC) { $cmakeArgs += "-DCMAKE_C_COMPILER=$env:CC" }
    if ($env:CXX) { $cmakeArgs += "-DCMAKE_CXX_COMPILER=$env:CXX" }
} else {
    $cmakeArgs += @("-G", "Visual Studio 17 2022", "-A", "x64")
}
& $CMake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw "Official libHttpClient configure failed" }
& $CMake --build $hcBuild --config Release --target libHttpClient --parallel 4
if ($LASTEXITCODE -ne 0) { throw "Official libHttpClient build failed" }
$http = Get-ChildItem -LiteralPath $hcBuild -Recurse -File -Filter 'libHttpClient.dll' | Select-Object -First 1
if (!$http) { throw "Expected libHttpClient.dll was not built" }

cargo test --locked --offline --release --target x86_64-pc-windows-msvc --lib
if ($LASTEXITCODE -ne 0) { throw "Root library tests failed" }
cargo build --locked --offline --release --target x86_64-pc-windows-msvc --bin hIvor
if ($LASTEXITCODE -ne 0) { throw "Runtime build failed" }
$exe = "target/x86_64-pc-windows-msvc/release/hIvor.exe"
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "hIvor.exe missing" }
& $exe --version
if ($LASTEXITCODE -ne 0) { throw "Version check failed" }

# Build artifact only; no game content or automatic release publication.
$stage = "dist/stage"
New-Item -ItemType Directory -Path $stage -Force | Out-Null
Copy-Item -LiteralPath $exe -Destination $stage -Force
Copy-Item -LiteralPath $http.FullName -Destination $stage -Force
Get-ChildItem -LiteralPath "target/official-sdk/runtime" | Copy-Item -Destination $stage -Recurse -Force
New-Item -ItemType Directory -Path "$stage/licenses" -Force | Out-Null
Get-ChildItem -LiteralPath "target/official-sdk/licenses" | Copy-Item -Destination "$stage/licenses" -Recurse -Force
Copy-Item -LiteralPath 'LICENSE','THIRD_PARTY_NOTICES.txt','README.md' -Destination $stage -Force
Copy-Item -LiteralPath 'reference/runtime/MiniXS/NOTICE' -Destination "$stage/licenses/MiniXS-NOTICE.txt" -Force
$zip = "dist/Windows-x64.zip"
Compress-Archive -Path "$stage/*" -DestinationPath $zip -Force
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  Windows-x64.zip" | Set-Content -LiteralPath "dist/SHA256SUMS.txt" -Encoding ascii
Write-Host "Build package: $zip"
