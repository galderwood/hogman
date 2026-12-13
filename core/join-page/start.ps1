# Join a Hogman pen on Windows (PowerShell 5.1 and PowerShell 7+).
#
#   $s = curl.exe -fsS 'https://<your pen>/start.ps1' | Out-String
#   if ($LASTEXITCODE -eq 0) { & ([scriptblock]::Create($s)) '<invite link or code>' }
#
# It's safe to read this first: it's short. It validates your invite link,
# downloads hogman.exe for this computer from the address in that link,
# verifies it against the SHA-256 published there, saves it as
# %USERPROFILE%\hogman.exe (keep it: it updates, shares things and leaves
# the pen later), and runs it.
#
# Your invite link is only sent to the pen host it belongs to -- never to any
# third party. Treat the command like a password and don't share it.
#
# Note: keep this file 7-bit ASCII so Windows PowerShell 5.1 captures it
# cleanly from curl.exe regardless of console codepage.
param(
    [string]$ExpectedHost = "",
    [switch]$LinkStdin,
    [switch]$InstallOnly,
    [Parameter(Position = 0)]
    [string]$Link = "",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$HogmanArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Pen gate host baked in by registrar at serve time (empty in static source).
$HogmanBakedHost = ''

function Say([string]$Message) {
    [Console]::Out.WriteLine($Message)
}

function Die([string]$Message) {
    throw (New-Object System.OperationCanceledException($Message))
}

function Test-SafeHost([string]$HostVal) {
    if ([string]::IsNullOrWhiteSpace($HostVal)) { return $false }
    if ($HostVal.Length -gt 253) { return $false }
    if ($HostVal.Contains("..")) { return $false }
    return ($HostVal -match '^[a-zA-Z0-9][a-zA-Z0-9.:-]*\z')
}

function Get-FileSHA256Hex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $hash = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Have-InteractiveConsole {
    try {
        return ([Environment]::UserInteractive -and (-not [Console]::IsInputRedirected))
    } catch {
        return $false
    }
}

function ConvertTo-CanonicalPenCode([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return "" }
    $stripped = $Raw.Trim() -replace '-', ''
    if ($stripped -notmatch '^[0-9a-zA-Z]+\z') { return "" }
    $canon = $stripped.ToLowerInvariant().Replace('o', '0').Replace('i', '1').Replace('l', '1')
    if ($canon -notmatch '^[0123456789abcdefghjkmnpqrstvwxyz]{12}\z') { return "" }
    return ($canon.Substring(0, 4) + "-" + $canon.Substring(4, 4) + "-" + $canon.Substring(8, 4))
}

function Get-HogmanArch {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        switch ($osArch) {
            "x64"   { return "amd64" }
            "arm64" { return "arm64" }
        }
    } catch {
        # Fall back to environment variables below on older .NET runtimes.
    }
    $raw = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch (($raw + "").ToUpperInvariant()) {
        "AMD64" { return "amd64" }
        "ARM64" { return "arm64" }
        default { Die "this Windows architecture ($raw) isn't supported yet: use 64-bit Windows (AMD64 or ARM64)" }
    }
}

function Parse-ExpectedSHA256([string]$SumsPath, [string]$TargetFile) {
    $want = ""
    $lines = Get-Content -LiteralPath $SumsPath
    foreach ($rawLine in $lines) {
        $line = ($rawLine + "").TrimEnd("`r")
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^([0-9a-fA-F]{64}) [ \*](.+)$') {
            $digest = $Matches[1].ToLowerInvariant()
            $name = $Matches[2]
            if ($name -eq $TargetFile) {
                if ($want -ne "") {
                    Die "SHA256SUMS lists $TargetFile more than once; refusing download"
                }
                $want = $digest
            }
        }
    }
    return $want
}

function Install-StagedBinary([string]$SourceBin, [string]$TargetPath) {
    $targetDir = Split-Path -Parent $TargetPath
    $stagePath = Join-Path $targetDir (".hogman.tmp." + [System.IO.Path]::GetRandomFileName() + ".exe")
    $moved = $false
    try {
        Copy-Item -LiteralPath $SourceBin -Destination $stagePath -Force
        try {
            Move-Item -LiteralPath $stagePath -Destination $TargetPath -Force
            $moved = $true
        } catch {
            # On Windows a running hogman.exe cannot be overwritten in place,
            # but it can be renamed aside to hogman.exe.old before moving the new binary in.
            $oldPath = $TargetPath + ".old"
            if (Test-Path -LiteralPath $oldPath) {
                try { Remove-Item -LiteralPath $oldPath -Force -ErrorAction Stop } catch {}
            }
            Move-Item -LiteralPath $TargetPath -Destination $oldPath -Force
            try {
                Move-Item -LiteralPath $stagePath -Destination $TargetPath -Force
                $moved = $true
            } catch {
                try { Move-Item -LiteralPath $oldPath -Destination $TargetPath -Force } catch {}
                throw
            }
            try { Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue } catch {}
        }
    } finally {
        if (-not $moved -and (Test-Path -LiteralPath $stagePath)) {
            try { Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function Download-AndInstall([string]$CurlExe, [string]$Arch, [string]$FileName, [string]$DestPath, [string]$SrcLabel, [string]$SumsUrl, [string]$BinUrl, [switch]$AllowRedirects) {
    $tmpRoot = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
    $tmpDir = Join-Path $tmpRoot ("hogman-" + [System.IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        Say ""
        Say "* Downloading hogman for Windows $Arch from $SrcLabel"
        $sumsPath = Join-Path $tmpDir "SHA256SUMS"
        $binPath = Join-Path $tmpDir "hogman.exe"

        $baseCurlArgs = @("--connect-timeout", "15", "--max-time", "120", "--proto", "=https")
        if ($AllowRedirects) {
            $sumsArgs = @("-fsSL", "--max-redirs", "5", "--proto-redir", "=https") + $baseCurlArgs
        } else {
            $sumsArgs = @("-fsS") + $baseCurlArgs
        }
        & $CurlExe @sumsArgs -o $sumsPath $SumsUrl | Out-Null
        if ($LASTEXITCODE -ne 0) { return 1 }

        $want = Parse-ExpectedSHA256 -SumsPath $sumsPath -TargetFile $FileName
        if ([string]::IsNullOrWhiteSpace($want)) { return 2 }

        $showProgress = $false
        if ($env:TERM -ne "dumb" -and $env:HOGMAN_NO_SPINNER -ne "1") {
            try { $showProgress = -not [Console]::IsErrorRedirected } catch { $showProgress = $false }
        }
        if ($showProgress) {
            if ($AllowRedirects) {
                $binArgs = @("-fL", "--progress-bar", "--max-redirs", "5", "--proto-redir", "=https") + $baseCurlArgs
            } else {
                $binArgs = @("-f", "--progress-bar") + $baseCurlArgs
            }
        } else {
            $binArgs = $sumsArgs
        }
        & $CurlExe @binArgs -o $binPath $BinUrl | Out-Null
        if ($LASTEXITCODE -ne 0) { return 3 }

        $got = Get-FileSHA256Hex -Path $binPath
        if ($got -ne $want) {
            Die "the download doesn't match its published SHA-256 (want $want, got $got); not running it"
        }
        Say "  checked: SHA-256 matches"

        try {
            Install-StagedBinary -SourceBin $binPath -TargetPath $DestPath
        } catch {
            return 4
        }
        Say "  saved as $DestPath (keep it: it updates, shares and leaves later)"
        return 0
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            try { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function Invoke-HogmanStart([hashtable]$State, [string]$ExpectedHostArg, [bool]$LinkStdinArg, [bool]$InstallOnlyArg, [string]$LinkArg, [string[]]$ExtraArgs) {
    $curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
    if (-not $curlCmd) {
        Die "curl.exe is required (included in Windows 10 1803+ and Windows 11)"
    }
    $curlExe = $curlCmd.Source

    $arch = Get-HogmanArch
    $file = "hogman-windows-$arch.exe"

    $homeDir = $env:USERPROFILE
    if ([string]::IsNullOrWhiteSpace($homeDir)) {
        $homeDir = $HOME
    }
    if ([string]::IsNullOrWhiteSpace($homeDir)) {
        Die "could not determine your user home directory (USERPROFILE)"
    }
    $destPath = Join-Path $homeDir "hogman.exe"

    $appData = $env:APPDATA
    if ([string]::IsNullOrWhiteSpace($appData)) {
        $appData = Join-Path $homeDir "AppData\Roaming"
    }
    $configBase = Join-Path $appData "hogman"

    $expected = if ($null -ne $ExpectedHostArg) { $ExpectedHostArg.Trim() } else { "" }
    if ([string]::IsNullOrWhiteSpace($expected) -and -not [string]::IsNullOrWhiteSpace($env:HOGMAN_EXPECTED_HOST)) {
        $expected = $env:HOGMAN_EXPECTED_HOST.Trim()
    }
    if (-not [string]::IsNullOrWhiteSpace($HogmanBakedHost)) {
        $baked = $HogmanBakedHost.Trim()
        if (-not (Test-SafeHost $baked)) {
            Die "unexpected baked host: $baked"
        }
        if (-not [string]::IsNullOrWhiteSpace($expected)) {
            if ($baked.ToLowerInvariant() -ne $expected.ToLowerInvariant()) {
                Die "refusing: script is pinned to $baked (expected $expected)"
            }
        } else {
            $expected = $baked
        }
    }

    # Check if this computer already belongs to any Hogman pens.
    $hasPens = $false
    $hostInPens = $false
    $firstPenHost = ""
    if (Test-Path -LiteralPath $configBase) {
        $configs = Get-ChildItem -LiteralPath $configBase -Directory -ErrorAction SilentlyContinue
        foreach ($dir in $configs) {
            $cfgPath = Join-Path $dir.FullName "config.json"
            if (-not (Test-Path -LiteralPath $cfgPath)) { continue }
            $hasPens = $true
            try {
                $rawCfg = [System.IO.File]::ReadAllText($cfgPath)
                if ($rawCfg -match '"login_server"\s*:\s*"https://([a-zA-Z0-9.:-]+)(?:/|")') {
                    $lsHost = $Matches[1]
                    if ($firstPenHost -eq "") { $firstPenHost = $lsHost }
                    if ($expected -ne "" -and $lsHost.ToLowerInvariant() -eq $expected.ToLowerInvariant()) {
                        $hostInPens = $true
                    }
                }
            } catch {
                # Ignore unreadable or malformed config.json when scanning existing pens.
            }
        }
    }

    $link = $LinkArg
    if ($LinkStdinArg) {
        if (-not [string]::IsNullOrEmpty($LinkArg)) {
            $ExtraArgs = @($LinkArg) + @($ExtraArgs)
        }
        $link = ""
    }

    if ($InstallOnlyArg) {
        if (-not [string]::IsNullOrWhiteSpace($LinkArg) -or $ExtraArgs.Count -gt 0) {
            Die "-InstallOnly does not accept extra arguments"
        }
        $rc = 1
        if (-not [string]::IsNullOrWhiteSpace($expected)) {
            if (-not (Test-SafeHost $expected)) {
                Die "unexpected host: $expected"
            }
            $rc = Download-AndInstall -CurlExe $curlExe -Arch $arch -FileName $file -DestPath $destPath `
                -SrcLabel $expected `
                -SumsUrl "https://$expected/join/dl/SHA256SUMS" `
                -BinUrl "https://$expected/join/dl/$file"
        } else {
            $ghBase = "https://github.com/galderwood/hogman/releases/latest/download"
            $rc = Download-AndInstall -CurlExe $curlExe -Arch $arch -FileName $file -DestPath $destPath `
                -SrcLabel "GitHub Releases" `
                -SumsUrl "$ghBase/hogman-SHA256SUMS" `
                -BinUrl "$ghBase/$file" `
                -AllowRedirects
        }
        switch ($rc) {
            0 { }
            1 { Die "couldn't reach download server" }
            2 { Die "there's no hogman for Windows $arch yet" }
            4 { Die "could not write $destPath (check permissions on $homeDir)" }
            default { Die "the download failed; try again" }
        }
        Say "Installed $destPath"
        Say "  Next: run & `"$destPath`" join --server <code> (or --member / --device)"
        return
    }

    # If run with no link or extra args on a machine that already has pens (and not
    # explicitly pinned to a brand-new pen host via -ExpectedHost / HOGMAN_EXPECTED_HOST),
    # install hogman.exe and run `hogman.exe update` instead of asking for an invite link.
    if ((-not $LinkStdinArg) -and [string]::IsNullOrWhiteSpace($link) -and ($ExtraArgs.Count -eq 0) -and $hasPens -and ([string]::IsNullOrWhiteSpace($expected) -or $hostInPens)) {
        Say "* Existing Hogman pen(s) found on this computer -- installing $destPath and running update"
        $installed = $false
        if (-not [string]::IsNullOrWhiteSpace($expected)) {
            if (-not (Test-SafeHost $expected)) {
                Die "unexpected host: $expected"
            }
            $rc = Download-AndInstall -CurlExe $curlExe -Arch $arch -FileName $file -DestPath $destPath `
                -SrcLabel $expected `
                -SumsUrl "https://$expected/join/dl/SHA256SUMS" `
                -BinUrl "https://$expected/join/dl/$file"
            if ($rc -eq 0) { $installed = $true }
        } else {
            if (-not [string]::IsNullOrWhiteSpace($firstPenHost) -and (Test-SafeHost $firstPenHost)) {
                $rc = Download-AndInstall -CurlExe $curlExe -Arch $arch -FileName $file -DestPath $destPath `
                    -SrcLabel $firstPenHost `
                    -SumsUrl "https://$firstPenHost/join/dl/SHA256SUMS" `
                    -BinUrl "https://$firstPenHost/join/dl/$file"
                if ($rc -eq 0) { $installed = $true }
            }
            if (-not $installed) {
                $ghBase = "https://github.com/galderwood/hogman/releases/latest/download"
                $rc = Download-AndInstall -CurlExe $curlExe -Arch $arch -FileName $file -DestPath $destPath `
                    -SrcLabel "GitHub Releases" `
                    -SumsUrl "$ghBase/hogman-SHA256SUMS" `
                    -BinUrl "$ghBase/$file" `
                    -AllowRedirects
                if ($rc -eq 0) { $installed = $true }
            }
        }
        if (-not $installed) {
            Die "could not download $file; try downloading it from https://hogman.network/dl/$file and running: $destPath update"
        }
        $legacyPath = Join-Path $homeDir "hogman-join.exe"
        if (Test-Path -LiteralPath $legacyPath) {
            Say "  note: once updated, you can delete $legacyPath"
        }
        Say "  (to join another pen later, run: $destPath join --member|--device|--server '<code>')"
        $global:LASTEXITCODE = 0
        & $destPath update
        if ($null -ne $LASTEXITCODE) { $State.ExitCode = [int]$LASTEXITCODE }
        return
    }

    if ([string]::IsNullOrWhiteSpace($link)) {
        if ($LinkStdinArg) {
            if ([Console]::IsInputRedirected) {
                $link = [Console]::In.ReadToEnd()
            } elseif (Have-InteractiveConsole) {
                $link = Read-Host "Paste your setup link (the full link, including everything after the #)"
            } else {
                Die "no terminal to ask for your setup link on; run hogman.exe share ... --link-stdin with the link on stdin"
            }
        } else {
            if (-not (Have-InteractiveConsole)) {
                Die "no terminal to ask for your invite link on; pass the link on the command line"
            }
            $link = Read-Host "Paste your invite link (the full link you were sent, including everything after the #)"
        }
        if ([string]::IsNullOrWhiteSpace($link)) {
            Die "no link given"
        }
    }
    $link = $link -replace '[\s\r\n\t]+', ''

    # Compact token form (t=<tok>, k=<key>, k=<key>&for=share, c=<code>) avoids
    # repeating the gate hostname when -ExpectedHost / HOGMAN_EXPECTED_HOST is pinned.
    # Short pen-code form (<pen>/<code>) hard-pins to <pen>.gate.hogman.network;
    # explicit <host>/<code> fails closed unless -ExpectedHost matches <host>.
    if ($link -match '^(t|k)=') {
        if ([string]::IsNullOrWhiteSpace($expected)) {
            Die "short token requires -ExpectedHost; paste the full https://<host>/join#... link instead"
        }
        if (-not (Test-SafeHost $expected)) {
            Die "unexpected host: $expected"
        }
        if ($link -notmatch '^(t=[a-zA-Z0-9._-]+|k=[a-zA-Z0-9._-]+(&for=share)?)\z') {
            Die "that doesn't look like a Hogman invite link (invalid token)"
        }
        $link = "https://$expected/join#$link"
    } elseif ($link -match '^(c|d|s|i)=(.*)\z') {
        $codePrefix = $Matches[1]
        $rawCode = $Matches[2]
        if ([string]::IsNullOrWhiteSpace($expected)) {
            Die "short code requires -ExpectedHost; paste the full https://<host>/join#$codePrefix=... link or <pen>/<code> instead"
        }
        if (-not (Test-SafeHost $expected)) {
            Die "unexpected host: $expected"
        }
        $fmtCode = ConvertTo-CanonicalPenCode -Raw $rawCode
        if ([string]::IsNullOrEmpty($fmtCode)) {
            Die "that doesn't look like a Hogman code (invalid code)"
        }
        $link = "https://$expected/join#$codePrefix=$fmtCode"
    } elseif (($link -notmatch '^https?://') -and ($link -match '^([^/]+)/([^/]+)\z')) {
        $left = $Matches[1]
        $right = $Matches[2]
        $fmtCode = ConvertTo-CanonicalPenCode -Raw $right
        if (-not [string]::IsNullOrEmpty($fmtCode)) {
            if ($left.Contains(".") -or $left.Contains(":")) {
                if ([string]::IsNullOrWhiteSpace($expected)) {
                    Die "short pen code with an explicit host requires -ExpectedHost; paste the full https://<host>/join#c=... link instead"
                }
                if (-not (Test-SafeHost $left)) {
                    Die "the link's address looks wrong: $left"
                }
                if ($left.ToLowerInvariant() -ne $expected.ToLowerInvariant()) {
                    Die "refusing link for $left (expected $expected)"
                }
                $link = "https://$expected/join#c=$fmtCode"
            } else {
                $pen = $left.ToLowerInvariant()
                if ($pen -notmatch '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z') {
                    Die "that doesn't look like a Hogman pen code (invalid pen name)"
                }
                $link = "https://$pen.gate.hogman.network/join#c=$fmtCode"
            }
        }
    }

    # https://<host>/join#t=... (invite), #k=... (device link), or #c=... (pen code).
    if ($link -notmatch '^https://') {
        Die "that doesn't look like a Hogman invite link (it starts https:// and contains /join#)"
    }
    if ($link -match '^https://([a-zA-Z0-9.:-]+)/join#(c|d|s|i)=([^&\s]+)(?:&fresh=1)?\z') {
        $linkHost = $Matches[1]
        if (-not (Test-SafeHost $linkHost)) {
            Die "the link's address looks wrong: $linkHost"
        }
        $codePrefix = $Matches[2]
        $rawCode = $Matches[3]
        $fmtCode = ConvertTo-CanonicalPenCode -Raw $rawCode
        if ([string]::IsNullOrEmpty($fmtCode)) {
            Die "that doesn't look like a Hogman code (invalid code)"
        }
        $link = "https://$linkHost/join#$codePrefix=$fmtCode"
    } elseif ($link -match '^https://([a-zA-Z0-9.:-]+)/join#(t=[a-zA-Z0-9._-]+|k=[a-zA-Z0-9._-]+(?:&(?:for=share|fresh=1))?)\z') {
        $linkHost = $Matches[1]
        if (-not (Test-SafeHost $linkHost)) {
            Die "the link's address looks wrong: $linkHost"
        }
    } else {
        Die "that doesn't look like a Hogman invite link (expected https://<host>/join#d=..., #s=..., #i=..., #c=..., #t=..., or #k=...)"
    }

    if (-not [string]::IsNullOrWhiteSpace($expected) -and $linkHost.ToLowerInvariant() -ne $expected.ToLowerInvariant()) {
        Die "refusing link for $linkHost (expected $expected)"
    }

    $rc = Download-AndInstall -CurlExe $curlExe -Arch $arch -FileName $file -DestPath $destPath `
        -SrcLabel $linkHost `
        -SumsUrl "https://$linkHost/join/dl/SHA256SUMS" `
        -BinUrl "https://$linkHost/join/dl/$file"
    switch ($rc) {
        0 { }
        1 { Die "couldn't reach https://$linkHost" }
        2 { Die "there's no hogman for Windows $arch yet" }
        4 { Die "could not write $destPath (check permissions on $homeDir)" }
        default { Die "the download failed; try again" }
    }

    # Unless the caller passed an explicit subcommand (e.g. share, join) or --version,
    # route through `hogman join --member|--device|--server` based on the link kind.
    $needsJoinSub = ($ExtraArgs.Count -eq 0) -or ($ExtraArgs[0] -like "-*" -and $ExtraArgs[0] -ne "--version")
    if ($needsJoinSub) {
        $roleFlag = "--member"
        if ($link -match '/join#s=' -or ($link -match '/join#k=' -and $link -match 'for=share')) {
            $roleFlag = "--server"
        } elseif ($link -match '/join#d=' -or $link -match '/join#k=') {
            $roleFlag = "--device"
        }
        $ExtraArgs = @("join", $roleFlag) + @($ExtraArgs)
    }

    $global:LASTEXITCODE = 0
    if ($LinkStdinArg) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $prevOutputEncoding = $OutputEncoding
        $prevConsoleInputEncoding = $null
        $OutputEncoding = $utf8NoBom
        try {
            $prevConsoleInputEncoding = [Console]::InputEncoding
            [Console]::InputEncoding = $utf8NoBom
        } catch {}
        try {
            if ($ExtraArgs.Count -gt 0) {
                $link | & $destPath @ExtraArgs "--link-stdin"
            } else {
                $link | & $destPath "--link-stdin"
            }
        } finally {
            $OutputEncoding = $prevOutputEncoding
            if ($null -ne $prevConsoleInputEncoding) {
                try { [Console]::InputEncoding = $prevConsoleInputEncoding } catch {}
            }
        }
    } elseif ($ExtraArgs.Count -gt 0) {
        & $destPath @ExtraArgs $link
    } else {
        & $destPath $link
    }
    if ($null -ne $LASTEXITCODE) { $State.ExitCode = [int]$LASTEXITCODE }
}

$runState = @{ ExitCode = 0 }
try {
    Invoke-HogmanStart -State $runState -ExpectedHostArg $ExpectedHost -LinkStdinArg ([bool]$LinkStdin) -InstallOnlyArg ([bool]$InstallOnly) -LinkArg $Link -ExtraArgs $HogmanArgs
} catch [System.OperationCanceledException] {
    [Console]::Error.WriteLine("")
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    $runState.ExitCode = 1
}
$global:LASTEXITCODE = [int]$runState.ExitCode
# Only call `exit` when executed as a standalone .ps1 file; calling `exit` inside
# `& ([scriptblock]::Create($s))` would close the user's interactive PowerShell window.
if (-not [string]::IsNullOrEmpty($PSCommandPath)) {
    exit $runState.ExitCode
}
