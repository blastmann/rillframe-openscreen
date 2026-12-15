[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OpenScreenCheckout,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$Protoc,
    [string]$BuildDir,
    [string]$Generator = 'Visual Studio 17 2022',
    [switch]$PlanOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') { throw 'This entry point builds the verifier natively on Windows.' }
$source = (Resolve-Path -LiteralPath $OpenScreenCheckout).Path
$out = [IO.Path]::GetFullPath($OutDir)
$repository = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'windows-cast-verifier.psm1') -ErrorAction Stop
$identity = Get-WindowsCastPathIdentity -Path $source
if (-not $BuildDir) {
    $BuildDir = Join-Path $repository ".tools/windows-cast-native/$identity"
}
$build = [IO.Path]::GetFullPath($BuildDir)
$project = Join-Path $PSScriptRoot 'windows-cast-native'
$sourceLock = Enter-WindowsCastVerifierLock -Resource Source -Path $source
try {
    $null = Get-WindowsCastVerifierInputs -OpenScreenCheckout $source -Protoc $Protoc
    $requiredFiles = @(
        'cast/sender/c_abi/rillframe_cast_auth.cc',
        'cast/sender/channel/cast_auth_util.cc',
        'third_party/abseil/src/CMakeLists.txt',
        'third_party/boringssl/src/CMakeLists.txt',
        'third_party/protobuf/CMakeLists.txt'
    )
    foreach ($relative in $requiredFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $source $relative) -PathType Leaf)) {
            throw "Missing pinned dependency or C ABI patch: $relative"
        }
    }
    $dependencyPins = @{
        'third_party/boringssl/src' = '26e8a8acb91a0cfbd2f95bf7245e2eb87d533a2f'
        'third_party/abseil/src' = '1fc748ff47859c3a041b9c2d7cfa5dfb22ae4ec6'
    }
    foreach ($dependency in $dependencyPins.Keys) {
        $actual = & git -C (Join-Path $source $dependency) rev-parse HEAD
        if ($LASTEXITCODE -ne 0 -or $actual -ne $dependencyPins[$dependency]) {
            throw "Dependency revision does not match pinned Open Screen: $dependency"
        }
    }
    if (-not (Select-String -LiteralPath (Join-Path $source 'cast/sender/channel/cast_auth_util.cc') -SimpleMatch 'AuthenticateChallengeReplyStrict(' -Quiet)) {
        throw 'The pinned strict authentication patch is missing.'
    }
    if ($Protoc) {
        $Protoc = (Resolve-Path -LiteralPath $Protoc).Path
        $version = & $Protoc --version
        if ($LASTEXITCODE -ne 0 -or $version -ne 'libprotoc 33.6') {
            throw 'Expected libprotoc 33.6 built from the pinned Open Screen Protobuf sources.'
        }
    }

    $dll = Join-Path $out 'rillframe_cast_auth.dll'
    if ($PlanOnly) {
        [pscustomobject]@{
            OpenScreenCheckout = $source
            Protoc = $Protoc
            OutDir = $out
            Dll = $dll
            ExportPatchAlreadyApplied = $true
        }
        return
    }

    $cmake = Get-Command cmake.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty Source
    if (-not $cmake) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
        if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
            $cmake = & $vswhere -products '*' -version '[17.0,18.0)' -latest `
                -requires Microsoft.VisualStudio.Component.VC.CMake.Project `
                -find 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe' |
                Select-Object -First 1
            if ($LASTEXITCODE -ne 0) { throw 'vswhere failed while locating Visual Studio CMake.' }
        }
        if (-not $cmake -or -not (Test-Path -LiteralPath $cmake -PathType Leaf)) {
            throw 'Install Visual Studio 2022 C++ CMake tools or add cmake.exe to PATH.'
        }
    }
    $buildLock = Enter-WindowsCastVerifierLock -Resource Build -Path $build
    try {
        $configure = Get-WindowsCastCmakeConfigureArguments -Project $project -Build $build `
            -Generator $Generator -OpenScreenCheckout $source -Protoc $Protoc
        & $cmake @configure | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not configure the Windows Cast verifier.' }
        & $cmake --build $build --config Release --parallel 2 --target rillframe_cast_auth | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not build the Windows Cast verifier.' }
        $builtDll = Join-Path $build 'Release/rillframe_cast_auth.dll'
        if (-not (Test-Path -LiteralPath $builtDll -PathType Leaf)) { throw 'Expected Windows Cast verifier output missing.' }

        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -LiteralPath $builtDll -Destination $dll -Force
        Write-Output $dll
    }
    finally {
        $buildLock.ReleaseMutex()
        $buildLock.Dispose()
    }
}
finally {
    $sourceLock.ReleaseMutex()
    $sourceLock.Dispose()
}
