[CmdletBinding()]
param(
    [string]$Workspace = (Join-Path $PSScriptRoot '../.tools/windows-cast-openscreen-fork')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'windows-cast-verifier.psm1') -ErrorAction Stop
$workspacePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Workspace)
$checkout = Join-Path $workspacePath 'openscreen'
$sourceLock = Enter-WindowsCastVerifierLock -Resource Source -Path $checkout
try {
    if (Test-Path -LiteralPath $checkout) {
        return (Get-WindowsCastVerifierInputs -OpenScreenCheckout $checkout).OpenScreenCheckout
    }

    $pin = Get-Content -LiteralPath "$PSScriptRoot/openscreen.lock.json" -Raw | ConvertFrom-Json
    $git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    if ($pin.repository -cne 'blastmann/rillframe-openscreen' -or $pin.windows -cnotmatch '^[0-9a-f]{40}$') {
        throw 'Unexpected Open Screen fork lock.'
    }
    $rootRevision = $pin.windows
    # These two dependencies are pinned by Open Screen's DEPS. Protobuf is vendored in Open Screen.
    $sources = @(
        @{ Path = ''; Url = "https://github.com/$($pin.repository).git"; Revision = $rootRevision },
        @{ Path = 'third_party/abseil/src'; Url = 'https://chromium.googlesource.com/external/github.com/abseil/abseil-cpp.git'; Revision = '1fc748ff47859c3a041b9c2d7cfa5dfb22ae4ec6' },
        @{ Path = 'third_party/boringssl/src'; Url = 'https://boringssl.googlesource.com/boringssl.git'; Revision = '26e8a8acb91a0cfbd2f95bf7245e2eb87d533a2f' }
    )
    New-Item -ItemType Directory -Path $workspacePath -Force | Out-Null
    $scratch = Join-Path $workspacePath ('.prepare-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch | Out-Null
    $previousGitPrompt = [Environment]::GetEnvironmentVariable('GIT_TERMINAL_PROMPT', 'Process')
    try {
        $env:GIT_TERMINAL_PROMPT = '0'
        foreach ($source in $sources) {
            $directory = if ($source.Path) { Join-Path $scratch $source.Path } else { $scratch }
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
            & $git -C $directory init --quiet
            if ($LASTEXITCODE -ne 0) { throw "Git could not initialize $directory." }
            & $git -C $directory fetch --quiet --no-tags --depth=1 $source.Url $source.Revision
            if ($LASTEXITCODE -ne 0) { throw "Could not fetch fixed revision $($source.Revision) from $($source.Url)." }
            $fetched = (& $git -C $directory rev-parse --verify FETCH_HEAD | Out-String).Trim()
            if ($LASTEXITCODE -ne 0 -or $fetched -cne $source.Revision) {
                throw "Fetched source does not match fixed revision $($source.Revision)."
            }
            # Keep source bytes as committed across platforms so the reviewed patches apply consistently.
            & $git -C $directory -c core.autocrlf=false checkout --quiet --detach $source.Revision
            if ($LASTEXITCODE -ne 0) { throw "Could not check out fixed revision $($source.Revision)." }
        }
        $null = Get-WindowsCastVerifierInputs -OpenScreenCheckout $scratch
        # Publish only a complete checkout, so interrupted attempts can be retried.
        [IO.Directory]::Move($scratch, $checkout)
        return (Get-WindowsCastVerifierInputs -OpenScreenCheckout $checkout).OpenScreenCheckout
    }
    finally {
        [Environment]::SetEnvironmentVariable('GIT_TERMINAL_PROMPT', $previousGitPrompt, 'Process')
        # Preserve an interrupted, isolated stage for inspection.
    }
}
finally {
    $sourceLock.ReleaseMutex()
    $sourceLock.Dispose()
}
