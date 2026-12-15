# Shared inputs and adjacent-DLL staging for the custom Windows host.
Set-StrictMode -Version 2.0

$openscreenLock = Get-Content -LiteralPath "$PSScriptRoot/openscreen.lock.json" -Raw | ConvertFrom-Json
if ($openscreenLock.repository -cne 'blastmann/rillframe-openscreen' -or $openscreenLock.windows -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Unexpected Open Screen fork lock.'
}
$openscreenRevision = $openscreenLock.windows
$verifierName = 'rillframe_cast_auth.dll'

function Assert-WindowsCastRegularPath {
    param([Parameter(Mandatory = $true)][string]$Path)

    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        $entry = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($entry -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Cast verifier path contains a reparse point: $current"
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}

function Get-WindowsCastPathIdentity {
    param([Parameter(Mandatory = $true)][string]$Path)

    $absolute = [IO.Path]::GetFullPath($Path).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($absolute.ToLowerInvariant()))
        return ([BitConverter]::ToString($digest) -replace '-', '').Substring(0, 20)
    }
    finally { $sha256.Dispose() }
}

function Get-WindowsCastCmakeConfigureArguments {
    param(
        [Parameter(Mandatory)][string]$Project,
        [Parameter(Mandatory)][string]$Build,
        [Parameter(Mandatory)][string]$Generator,
        [Parameter(Mandatory)][string]$OpenScreenCheckout,
        [string]$Protoc
    )

    # CMake can reparse source paths when expanding lists into target sources.
    # Forward slashes keep a Windows directory such as "\a" from becoming an escape.
    $checkout = $OpenScreenCheckout.Replace('\', '/')
    $hostProtoc = if ($Protoc) { $Protoc.Replace('\', '/') } else { '' }
    @(
        '-S', $Project.Replace('\', '/'), '-B', $Build.Replace('\', '/'),
        '-G', $Generator, '-A', 'x64', "-DOPENSCREEN_CHECKOUT:PATH=$checkout",
        "-DRILLFRAME_HOST_PROTOC:FILEPATH=$hostProtoc", '-DRILLFRAME_BUILD_CAST_FIXTURE=OFF'
    )
}

function Enter-WindowsCastVerifierLock {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Source', 'Build')][string]$Resource,
        [Parameter(Mandatory = $true)][string]$Path
    )

    Assert-WindowsCastRegularPath -Path $Path
    $identity = Get-WindowsCastPathIdentity -Path $Path
    $mutex = [Threading.Mutex]::new($false, "RillframeCastVerifier-$Resource-$identity")
    try {
        try {
            if (-not $mutex.WaitOne([TimeSpan]::FromMinutes(15))) {
                throw "Another Windows Cast verifier process still holds the $Resource lock: $Path"
            }
        }
        catch [Threading.AbandonedMutexException] {
            # A crashed process released ownership. The caller validates the data under the lock.
        }
        return $mutex
    }
    catch {
        $mutex.Dispose()
        throw
    }
}

function Get-WindowsCastVerifierInputs {
    param(
        [Parameter(Mandatory = $true)][string]$OpenScreenCheckout,
        [string]$Protoc
    )

    if (-not [IO.Path]::IsPathRooted($OpenScreenCheckout)) {
        throw 'The Open Screen checkout path must be absolute.'
    }
    $checkout = [IO.Path]::GetFullPath($OpenScreenCheckout)
    Assert-WindowsCastRegularPath -Path $checkout
    if (-not (Test-Path -LiteralPath $checkout -PathType Container)) {
        throw "Prepared Open Screen checkout is missing: $checkout"
    }
    $git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $resolvedGitRoot = (& $git -C $checkout rev-parse --show-toplevel | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $resolvedGitRoot -or
        -not [IO.Path]::GetFullPath($resolvedGitRoot).TrimEnd([IO.Path]::DirectorySeparatorChar).Equals(
            $checkout.TrimEnd([IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) {
        throw "Use the root directory of the prepared Open Screen checkout: $checkout"
    }
    $pins = [ordered]@{
        '.'                     = $openscreenRevision
        'third_party/abseil/src' = '1fc748ff47859c3a041b9c2d7cfa5dfb22ae4ec6'
        'third_party/boringssl/src' = '26e8a8acb91a0cfbd2f95bf7245e2eb87d533a2f'
    }
    foreach ($source in $pins.GetEnumerator()) {
        $sourcePath = Join-Path $checkout $source.Key
        Assert-WindowsCastRegularPath -Path $sourcePath
        $actualRevision = (& $git -C $sourcePath rev-parse --verify HEAD 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $actualRevision -cne $source.Value) {
            throw "Cast verifier source '$($source.Key)' must be at pinned revision $($source.Value)."
        }
        & $git -C $sourcePath diff --quiet HEAD --
        if ($LASTEXITCODE -ne 0) { throw "Modified Open Screen fork or nested input: $sourcePath" }
    }

    $builder = Join-Path $PSScriptRoot 'build-windows-cast-verifier.ps1'
    Assert-WindowsCastRegularPath -Path $builder
    if (-not (Test-Path -LiteralPath $builder -PathType Leaf)) {
        throw "The repository Windows verifier builder is missing: $builder"
    }
    $resolvedProtoc = $null
    if ($Protoc) {
        if (-not [IO.Path]::IsPathRooted($Protoc)) {
            throw 'The protoc path must be absolute.'
        }
        $resolvedProtoc = [IO.Path]::GetFullPath($Protoc)
        Assert-WindowsCastRegularPath -Path $resolvedProtoc
        if (-not (Test-Path -LiteralPath $resolvedProtoc -PathType Leaf)) {
            throw "Specified host protoc is missing: $resolvedProtoc"
        }
    }
    [pscustomobject]@{
        OpenScreenCheckout = $checkout
        SourceRevision     = $openscreenRevision
        Builder            = $builder
        Protoc             = $resolvedProtoc
    }
}

Export-ModuleMember -Function Get-WindowsCastPathIdentity, Get-WindowsCastCmakeConfigureArguments, Enter-WindowsCastVerifierLock, Get-WindowsCastVerifierInputs
