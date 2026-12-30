# Installs lafke on Windows. The counterpart of install.sh.
#
#   irm https://lafke.sh/install.ps1 | iex
#
# Options are parameters when run as a file, or environment variables of the same
# purpose: VERSION, INSTALL_DIR, SKIP_ATTESTATION, SKIP_ENGINE, REPO.
#
# Everything runs in a child scope and fails with `throw`, never `exit`, so that
# `iex` neither changes nor closes the caller's session. Keep this file ASCII.
& {
    param(
        [string]$Version = $env:VERSION,
        [switch]$SkipAttestation,
        [switch]$SkipEngine
    )

    $ErrorActionPreference = 'Stop'
    # The progress bar makes downloads very slow in Windows PowerShell.
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if ($env:SKIP_ATTESTATION) { $SkipAttestation = $true }
    if ($env:SKIP_ENGINE) { $SkipEngine = $true }
    $repo = if ($env:REPO) { $env:REPO } else { 'lafke/lafke' }
    $installDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\lafke' }

    # The registry has the architecture of the machine; the environment of an
    # emulated process does not.
    $machine = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
    switch ($machine) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { throw "unsupported architecture: $machine" }
    }

    $hasGh = [bool](Get-Command gh -CommandType Application -ErrorAction SilentlyContinue)

    if (-not $SkipAttestation -and -not $hasGh) {
        throw ("the GitHub CLI (gh) is required to verify provenance. " +
            "Install gh, or set `$env:SKIP_ATTESTATION = '1' to install without it.")
    }

    if (-not $Version) {
        if ($hasGh) {
            $Version = gh release view --repo $repo --json tagName --jq .tagName
            if ($LASTEXITCODE -ne 0) { throw 'could not resolve latest release; if gh is not signed in, run: gh auth login' }
        } else {
            $headers = @{}
            $token = if ($env:GH_TOKEN) { $env:GH_TOKEN } else { $env:GITHUB_TOKEN }
            if ($token) { $headers.Authorization = "Bearer $token" }
            $Version = (Invoke-RestMethod -UseBasicParsing -Headers $headers "https://api.github.com/repos/$repo/releases/latest").tag_name
        }
    }
    if (-not $Version) { throw 'could not resolve latest release' }

    $archive = "lafke_windows_$arch.zip"

    Write-Host "lafke $Version (windows/$arch)"
    Write-Host "install dir: $installDir"

    function Confirm-Attestation($path) {
        gh attestation verify $path --repo $repo
        if ($LASTEXITCODE -ne 0) {
            throw "attestation verification failed for $(Split-Path -Leaf $path); if gh is not signed in, run: gh auth login"
        }
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "downloading $archive"
        $archivePath = Join-Path $tmp $archive
        $checksums = Join-Path $tmp 'checksums.txt'
        if ($hasGh) {
            gh release download $Version --repo $repo --pattern $archive --pattern checksums.txt --dir $tmp
            if ($LASTEXITCODE -ne 0) { throw 'download failed; if gh is not signed in, run: gh auth login' }
        } else {
            $base = "https://github.com/$repo/releases/download/$Version"
            Invoke-WebRequest -UseBasicParsing "$base/checksums.txt" -OutFile $checksums
            Invoke-WebRequest -UseBasicParsing "$base/$archive" -OutFile $archivePath
        }

        $expected = Get-Content $checksums |
            ForEach-Object { , ($_ -split '\s+') } |
            Where-Object { $_[1] -eq $archive } |
            ForEach-Object { $_[0] } |
            Select-Object -First 1
        if (-not $expected) { throw "no checksum for $archive" }
        $got = (Get-FileHash -Algorithm SHA256 $archivePath).Hash.ToLowerInvariant()
        if ($got -ne $expected) {
            throw "checksum mismatch for ${archive}: expected $expected, got $got"
        }
        Write-Host "checksum ok: sha256:$got"

        # The archive and the executable in it must carry a valid GitHub attestation
        # from $repo. Nothing is installed until they do.
        if ($SkipAttestation) {
            Write-Warning 'attestation verification skipped'
        } else {
            Write-Host "verifying attestation from $repo"
            Confirm-Attestation $archivePath
        }

        Expand-Archive -Path $archivePath -DestinationPath $tmp -Force
        $binary = Join-Path $tmp 'lafke.exe'

        if (-not $SkipAttestation) {
            Confirm-Attestation $binary
            Write-Host 'attestation ok'
        }

        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        $installed = Join-Path (Resolve-Path $installDir).ProviderPath 'lafke.exe'
        Copy-Item $binary $installed -Force
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    Write-Host ''
    Write-Host 'installed:'
    Write-Host "  $installed"
    & $installed version
    if ($LASTEXITCODE -ne 0) { throw 'the installed lafke does not run' }

    # The analysis engine is released separately; the CLI downloads and verifies it.
    if ($SkipEngine) {
        Write-Host ''
        Write-Host 'skipped the analysis engine; install it later with: lafke engine install'
    } else {
        $engineArgs = @('engine', 'install')
        if ($SkipAttestation) { $engineArgs += '--skip-attestation' }
        & $installed @engineArgs
        if ($LASTEXITCODE -ne 0) { throw 'engine installation failed' }
    }

    $dir = Split-Path -Parent $installed
    if (($env:Path -split ';' | ForEach-Object { $_.TrimEnd('\') }) -notcontains $dir.TrimEnd('\')) {
        Write-Host ''
        Write-Host "$dir is not on your PATH; add it, then open a new terminal:"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';$dir', 'User')"
    }

    Write-Host ''
    Write-Host 'get started: lafke --help'
} @args
