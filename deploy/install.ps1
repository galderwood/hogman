# Install Hogman (single-binary hogman) on Windows (PowerShell 5.1 and PowerShell 7+, zero UAC).
#
#   irm https://hogman.network/install.ps1 | iex
#
# Or with explicit options:
#   $s = irm https://hogman.network/install.ps1
#   & ([scriptblock]::Create($s)) -Version v0.2.1 -BinDir C:\Tools\Hogman -NoPath
#
# Security boundary:
#   Downloads strictly over HTTPS from GitHub Releases and verifies:
#     1. Domain-separated Ed25519 release signature ("hogman-client-release-v2\n" || hogman-SHA256SUMS)
#        against the pinned release public key via pure managed C# RFC 8032.
#     2. On default `latest` installs, domain-separated Ed25519 promotion signature
#        ("hogman-client-promote-v2\n" || hogman-PROMOTION) against the dedicated pinned promotion
#        public key, binding sha256sums_sha256, version, and serial to hogman-SHA256SUMS.
#     3. Binary SHA-256 against the verified manifest before legacy cutover and atomic replacement.
#   Once installed, `hogman update` enforces strict AND dual Ed25519 + FIPS 204 ML-DSA-87
#   verification plus monotonic serial anti-rollback.
#
# Note: keep this file strictly 7-bit ASCII with LF line endings so Windows PowerShell 5.1
# parses it cleanly regardless of console codepage.
param(
    [string]$Version = "",
    [string]$BinDir = "",
    [switch]$NoPath,
    [switch]$Server
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$HogmanReleasesBaseUrl = "https://github.com/galderwood/hogman/releases"

# Pinned Ed25519 release signing public keyring (must match
# crates/hogman-cli/src/update/verifier.rs PINNED_ED25519_SPKI_B64).
$HogmanReleaseEd25519PubKeysPEM = @'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAr8KUkcvnezl/nkTO/zIih1byfLYN62hNhtI0lQzUN3g=
-----END PUBLIC KEY-----
'@

# Pinned dedicated Ed25519 promotion signing public keyring (R2-C1, must match
# crates/hogman-cli/src/update/verifier.rs PINNED_PROMOTION_ED25519_SPKI_B64).
$HogmanPromotionEd25519PubKeysPEM = @'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA6+VEVk2P1lbb5HmcLgP561jHhy7EfnVNdAKri0hrw58=
-----END PUBLIC KEY-----
'@

$MaxManifestBytes = 262144
$MaxPromotionBytes = 16384
$MaxSigBytes = 16384
$MaxBinaryBytes = 134217728
$DownloadMaxAttempts = 3
$DownloadSpeedLimit = 65536
$DownloadSpeedTime = 10
$EndWaitAttempts = 25
$EndWaitIntervalMs = 200

function Say([string]$Message) {
    [Console]::Out.WriteLine($Message)
}

function Die([string]$Message) {
    throw (New-Object System.OperationCanceledException($Message))
}

function Test-ValidVersionTag([string]$Tag) {
    if ([string]::IsNullOrWhiteSpace($Tag)) { return $false }
    if ($Tag.Length -gt 64) { return $false }
    if ($Tag.Contains("..")) { return $false }
    return ($Tag -cmatch '^v[0-9]{1,2}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z')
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

function Get-HogmanWindowsArch {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        switch ($osArch) {
            "x64"   { return "amd64" }
            "arm64" { Die "Windows ARM64 is not supported yet (Hogman currently ships 64-bit Windows amd64/x64 binaries)" }
            default { Die "Windows architecture ($osArch) is not supported yet (Hogman currently ships 64-bit Windows amd64/x64 binaries)" }
        }
    } catch [System.OperationCanceledException] {
        throw
    } catch {
        # Fall back to environment variables on older .NET runtimes.
    }
    $raw = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch (($raw + "").ToUpperInvariant()) {
        "AMD64" { return "amd64" }
        "ARM64" { Die "Windows ARM64 is not supported yet (Hogman currently ships 64-bit Windows amd64/x64 binaries)" }
        default { Die "Windows architecture ($raw) is not supported yet (Hogman currently ships 64-bit Windows amd64/x64 binaries)" }
    }
}

function Initialize-HogmanEd25519 {
    if (([System.Management.Automation.PSTypeName]'HogmanInstallEd25519V2').Type) {
        return
    }
    $csharp = @'
using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

public static class HogmanInstallEd25519V2
{
    private static readonly byte[] SpkiPrefix = new byte[] {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
    private static readonly BigInteger D = Mod(new BigInteger(-121665) * ModInv(new BigInteger(121666)));
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(new BigInteger(2), (P - 1) >> 2, P);
    private static readonly BigInteger Bx = BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202", CultureInfo.InvariantCulture);
    private static readonly BigInteger By = Mod(new BigInteger(4) * ModInv(new BigInteger(5)));
    private static readonly BigInteger[] BasePoint = new BigInteger[] { Bx, By, BigInteger.One, Mod(Bx * By) };

    private static BigInteger Mod(BigInteger x)
    {
        BigInteger r = x % P;
        if (r.Sign < 0)
        {
            r += P;
        }
        return r;
    }

    private static BigInteger ModInv(BigInteger x)
    {
        return BigInteger.ModPow(Mod(x), P - 2, P);
    }

    private static BigInteger FromUnsignedLE(byte[] src, int offset, int count)
    {
        byte[] buf = new byte[count + 1];
        Buffer.BlockCopy(src, offset, buf, 0, count);
        buf[count] = 0;
        return new BigInteger(buf);
    }

    private static BigInteger[] DecodePoint(byte[] enc, int offset)
    {
        int sign = (enc[offset + 31] >> 7) & 1;
        byte[] yBytes = new byte[33];
        Buffer.BlockCopy(enc, offset, yBytes, 0, 32);
        yBytes[31] = (byte)(yBytes[31] & 0x7F);
        yBytes[32] = 0;
        BigInteger y = new BigInteger(yBytes);
        if (y >= P)
        {
            return null;
        }
        BigInteger y2 = Mod(y * y);
        BigInteger u = Mod(y2 - BigInteger.One);
        BigInteger v = Mod(D * y2 + BigInteger.One);
        BigInteger v3 = Mod(Mod(v * v) * v);
        BigInteger v7 = Mod(Mod(v3 * v3) * v);
        BigInteger uv7 = Mod(u * v7);
        BigInteger x = Mod(Mod(u * v3) * BigInteger.ModPow(uv7, (P - 5) >> 3, P));
        BigInteger vx2 = Mod(v * Mod(x * x));
        if (vx2 != u)
        {
            if (vx2 == Mod(-u))
            {
                x = Mod(x * SqrtM1);
            }
            else
            {
                return null;
            }
        }
        if (x.IsZero && sign == 1)
        {
            return null;
        }
        int xParity = x.IsEven ? 0 : 1;
        if (xParity != sign)
        {
            x = Mod(-x);
        }
        return new BigInteger[] { x, y, BigInteger.One, Mod(x * y) };
    }

    private static BigInteger[] PointAdd(BigInteger[] p1, BigInteger[] p2)
    {
        BigInteger a = Mod((p1[1] - p1[0]) * (p2[1] - p2[0]));
        BigInteger b = Mod((p1[1] + p1[0]) * (p2[1] + p2[0]));
        BigInteger c = Mod(Mod(new BigInteger(2) * p1[3] * p2[3]) * D);
        BigInteger dd = Mod(new BigInteger(2) * p1[2] * p2[2]);
        BigInteger e = Mod(b - a);
        BigInteger f = Mod(dd - c);
        BigInteger g = Mod(dd + c);
        BigInteger h = Mod(b + a);
        return new BigInteger[] { Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h) };
    }

    private static BigInteger[] ScalarMul(BigInteger[] pt, BigInteger k)
    {
        BigInteger[] acc = new BigInteger[] { BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero };
        BigInteger[] q = pt;
        while (k.Sign > 0)
        {
            if (!k.IsEven)
            {
                acc = PointAdd(acc, q);
            }
            q = PointAdd(q, q);
            k >>= 1;
        }
        return acc;
    }

    private static bool PointEqual(BigInteger[] p1, BigInteger[] p2)
    {
        return Mod(p1[0] * p2[2]) == Mod(p2[0] * p1[2])
            && Mod(p1[1] * p2[2]) == Mod(p2[1] * p1[2]);
    }

    public static bool Verify(byte[] pubKey, byte[] message, byte[] signature)
    {
        if (pubKey == null || message == null || signature == null)
        {
            return false;
        }
        if (pubKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }
        BigInteger[] aPt = DecodePoint(pubKey, 0);
        if (aPt == null)
        {
            return false;
        }
        BigInteger[] rPt = DecodePoint(signature, 0);
        if (rPt == null)
        {
            return false;
        }
        BigInteger s = FromUnsignedLE(signature, 32, 32);
        if (s >= L)
        {
            return false;
        }
        byte[] hashInput = new byte[64 + message.Length];
        Buffer.BlockCopy(signature, 0, hashInput, 0, 32);
        Buffer.BlockCopy(pubKey, 0, hashInput, 32, 32);
        Buffer.BlockCopy(message, 0, hashInput, 64, message.Length);
        byte[] hBytes;
        using (SHA512 sha = SHA512.Create())
        {
            hBytes = sha.ComputeHash(hashInput);
        }
        BigInteger k = FromUnsignedLE(hBytes, 0, 64) % L;
        BigInteger[] lhs = ScalarMul(BasePoint, s);
        BigInteger[] rhs = PointAdd(rPt, ScalarMul(aPt, k));
        return PointEqual(lhs, rhs);
    }

    public static bool VerifyDomainSeparatedPEM(string pemText, string domain, byte[] payload, byte[] signature)
    {
        if (string.IsNullOrEmpty(pemText) || string.IsNullOrEmpty(domain) || payload == null || payload.Length == 0 || signature == null || signature.Length != 64)
        {
            return false;
        }
        byte[] prefix = Encoding.ASCII.GetBytes(domain + "\n");
        byte[] message = new byte[prefix.Length + payload.Length];
        Buffer.BlockCopy(prefix, 0, message, 0, prefix.Length);
        Buffer.BlockCopy(payload, 0, message, prefix.Length, payload.Length);
        return VerifyAnyPEM(pemText, message, signature);
    }

    public static bool VerifyAnyPEM(string pemText, byte[] message, byte[] signature)
    {
        if (string.IsNullOrEmpty(pemText) || message == null || message.Length == 0 || signature == null || signature.Length != 64)
        {
            return false;
        }
        const string beginMarker = "-----BEGIN PUBLIC KEY-----";
        const string endMarker = "-----END PUBLIC KEY-----";
        int pos = 0;
        while (pos < pemText.Length)
        {
            int start = pemText.IndexOf(beginMarker, pos, StringComparison.Ordinal);
            if (start < 0)
            {
                break;
            }
            int bodyStart = start + beginMarker.Length;
            int end = pemText.IndexOf(endMarker, bodyStart, StringComparison.Ordinal);
            if (end < 0)
            {
                break;
            }
            pos = end + endMarker.Length;
            string body = pemText.Substring(bodyStart, end - bodyStart);
            StringBuilder sb = new StringBuilder(body.Length);
            for (int i = 0; i < body.Length; i++)
            {
                char c = body[i];
                if (!char.IsWhiteSpace(c))
                {
                    sb.Append(c);
                }
            }
            byte[] der;
            try
            {
                der = Convert.FromBase64String(sb.ToString());
            }
            catch (FormatException)
            {
                continue;
            }
            if (der.Length != 44)
            {
                continue;
            }
            bool prefixOk = true;
            for (int i = 0; i < 12; i++)
            {
                if (der[i] != SpkiPrefix[i])
                {
                    prefixOk = false;
                    break;
                }
            }
            if (!prefixOk)
            {
                continue;
            }
            byte[] rawPub = new byte[32];
            Buffer.BlockCopy(der, 12, rawPub, 0, 32);
            if (Verify(rawPub, message, signature))
            {
                return true;
            }
        }
        return false;
    }
}
'@
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        Add-Type -TypeDefinition $csharp -ReferencedAssemblies @("System.Numerics") -ErrorAction Stop
    } else {
        Add-Type -TypeDefinition $csharp -ErrorAction Stop
    }
}

function Test-DomainEd25519File([string]$PemKeys, [string]$Domain, [string]$PayloadPath, [string]$SigPath, [int]$MaxBytes) {
    $payloadInfo = Get-Item -LiteralPath $PayloadPath -ErrorAction Stop
    if ($payloadInfo.Length -le 0 -or $payloadInfo.Length -gt $MaxBytes) {
        return $false
    }
    $sigInfo = Get-Item -LiteralPath $SigPath -ErrorAction Stop
    if ($sigInfo.Length -ne 64) {
        return $false
    }
    $payloadBytes = [System.IO.File]::ReadAllBytes($PayloadPath)
    $sigBytes = [System.IO.File]::ReadAllBytes($SigPath)
    if ($null -eq $payloadBytes -or $payloadBytes.Length -eq 0 -or $payloadBytes.Length -gt $MaxBytes -or $null -eq $sigBytes -or $sigBytes.Length -ne 64) {
        return $false
    }
    Initialize-HogmanEd25519
    return [HogmanInstallEd25519V2]::VerifyDomainSeparatedPEM($PemKeys, $Domain, $payloadBytes, $sigBytes)
}

function Parse-ManifestHeaders([string]$SumsPath) {
    $ver = ""
    $serial = ""
    $lines = Get-Content -LiteralPath $SumsPath
    foreach ($rawLine in $lines) {
        $line = ($rawLine + "").TrimEnd("`r")
        if ($line.StartsWith("# hogman-release-version: ", [System.StringComparison]::Ordinal)) {
            if ($ver -cne "") { Die "duplicate '# hogman-release-version:' header in hogman-SHA256SUMS" }
            $v = $line.Substring("# hogman-release-version: ".Length)
            if ($v.Contains("..") -or ($v -cnotmatch '^[0-9]{1,2}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z')) {
                Die "invalid '# hogman-release-version:' value '$v' in hogman-SHA256SUMS"
            }
            $ver = $v
        } elseif ($line.StartsWith("# hogman-release-serial: ", [System.StringComparison]::Ordinal)) {
            if ($serial -cne "") { Die "duplicate '# hogman-release-serial:' header in hogman-SHA256SUMS" }
            $s = $line.Substring("# hogman-release-serial: ".Length)
            if ($s -cnotmatch '^[1-9][0-9]*\z') {
                Die "invalid '# hogman-release-serial:' value '$s' in hogman-SHA256SUMS"
            }
            $serial = $s
        } elseif ($line.StartsWith("#", [System.StringComparison]::Ordinal)) {
            Die "unrecognized header line in hogman-SHA256SUMS"
        }
    }
    if ([string]::IsNullOrEmpty($ver) -or [string]::IsNullOrEmpty($serial)) {
        Die "hogman-SHA256SUMS is missing required version/serial headers"
    }
    return @{ Version = $ver; Serial = $serial }
}

function Parse-ExpectedSHA256([string]$SumsPath, [string]$TargetFile) {
    $want = ""
    $lines = Get-Content -LiteralPath $SumsPath
    foreach ($rawLine in $lines) {
        $line = ($rawLine + "").TrimEnd("`r")
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#", [System.StringComparison]::Ordinal)) { continue }
        if ($line -cmatch '^([0-9a-fA-F]{64}) [ \*](.+)\z') {
            $digest = $Matches[1].ToLowerInvariant()
            $name = $Matches[2]
            if ($name -ceq $TargetFile) {
                if ($want -cne "") {
                    Die "hogman-SHA256SUMS lists $TargetFile more than once; refusing install"
                }
                $want = $digest
            }
        }
    }
    return $want
}

function Parse-PromotionStatement([string]$PromoPath) {
    $bytes = [System.IO.File]::ReadAllBytes($PromoPath)
    if ($null -eq $bytes -or $bytes.Length -eq 0 -or $bytes.Length -gt $MaxPromotionBytes) {
        Die "invalid hogman-PROMOTION size"
    }
    if ($bytes[$bytes.Length - 1] -ne 0x0A) {
        Die "hogman-PROMOTION must be LF-terminated"
    }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $b = $bytes[$i]
        if ($b -eq 0x0D) {
            Die "hogman-PROMOTION must use strict LF line endings (CR forbidden)"
        }
        if (($b -lt 0x20 -and $b -ne 0x0A) -or $b -ge 0x7F) {
            Die "hogman-PROMOTION contains forbidden control or non-ASCII bytes"
        }
    }
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    $body = $text.Substring(0, $text.Length - 1)
    $lines = $body.Split("`n")
    if ($lines.Count -ne 7) {
        Die "malformed hogman-PROMOTION (expected 7 lines, got $($lines.Count))"
    }
    if ($lines[0] -cne "hogman-client-promote-v2") {
        Die "unexpected hogman-PROMOTION header '$($lines[0])'"
    }
    $fields = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -cmatch '\s') {
            Die "hogman-PROMOTION line contains forbidden whitespace"
        }
        $eq = $line.IndexOf('=')
        if ($eq -le 0) {
            Die "malformed line in hogman-PROMOTION"
        }
        $k = $line.Substring(0, $eq)
        $v = $line.Substring($eq + 1)
        if ([string]::IsNullOrEmpty($v)) {
            Die "empty value for '$k' in hogman-PROMOTION"
        }
        if ($fields.ContainsKey($k)) {
            Die "duplicate field '$k' in hogman-PROMOTION"
        }
        $fields[$k] = $v
    }
    $requiredKeys = @("version", "serial", "sha256sums_sha256", "decision_ref", "staging_signoff_ref", "cutover_decision_ref")
    if ($fields.Count -ne $requiredKeys.Count) {
        Die "unexpected or missing fields in hogman-PROMOTION"
    }
    foreach ($rk in $requiredKeys) {
        if (-not $fields.ContainsKey($rk)) {
            Die "hogman-PROMOTION missing required field '$rk'"
        }
    }
    if (-not (Test-ValidVersionTag $fields["version"])) {
        Die "invalid version '$($fields["version"])' in hogman-PROMOTION"
    }
    if ($fields["serial"] -cnotmatch '^[1-9][0-9]*\z') {
        Die "invalid serial '$($fields["serial"])' in hogman-PROMOTION"
    }
    if ($fields["sha256sums_sha256"] -cnotmatch '^[0-9a-f]{64}\z') {
        Die "invalid sha256sums_sha256 in hogman-PROMOTION"
    }
    if ($fields["decision_ref"] -cnotmatch '^D-[1-9][0-9]*\z' -or $fields["cutover_decision_ref"] -cnotmatch '^D-[1-9][0-9]*\z') {
        Die "invalid decision reference in hogman-PROMOTION"
    }
    if ($fields["staging_signoff_ref"] -cnotmatch '^#[1-9][0-9]*\z') {
        Die "invalid staging_signoff_ref in hogman-PROMOTION"
    }
    if ($fields["decision_ref"] -ceq $fields["cutover_decision_ref"]) {
        Die "hogman-PROMOTION cutover_decision_ref must differ from decision_ref"
    }
    return $fields
}

function Test-AllowedRedirectHost([string]$ExpectedHost, [string]$GotHost) {
    if ([string]::IsNullOrWhiteSpace($ExpectedHost) -or [string]::IsNullOrWhiteSpace($GotHost)) {
        return $false
    }
    $exp = $ExpectedHost.ToLowerInvariant()
    $got = $GotHost.ToLowerInvariant()
    if ($got -eq $exp) { return $true }
    if ($exp -eq "github.com") {
        return ($got -eq "objects.githubusercontent.com" -or $got -eq "release-assets.githubusercontent.com")
    }
    return $false
}

function Invoke-PinnedCurlDownload([string]$CurlExe, [string]$Url, [string]$DestPath, [int]$MaxBytes, [int]$TimeoutSec, [switch]$ShowProgress) {
    $origUri = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$origUri)) {
        Die "invalid download URL: $Url"
    }
    if ($origUri.Scheme -ne "https" -or -not [string]::IsNullOrEmpty($origUri.UserInfo)) {
        Die "refusing non-HTTPS or credentialed download URL"
    }
    $expectedHost = $origUri.Host.ToLowerInvariant()
    $baseArgs = @(
        "--tlsv1.2",
        "--connect-timeout", "15",
        "--max-time", "$TimeoutSec",
        "--speed-limit", "$DownloadSpeedLimit",
        "--speed-time", "$DownloadSpeedTime",
        "--max-filesize", "$MaxBytes",
        "--proto", "=https"
    )
    if ($ShowProgress) {
        $modeArgs = @("-f", "--progress-bar")
    } else {
        $modeArgs = @("-fsS")
    }

    for ($attempt = 1; $attempt -le $DownloadMaxAttempts; $attempt++) {
        $curUrl = $Url
        $retryable = $false
        for ($hop = 0; $hop -le 5; $hop++) {
            if (Test-Path -LiteralPath $DestPath) {
                Remove-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue
            }
            $curlArgs = $modeArgs + $baseArgs + @("-w", '%{http_code}\n%{redirect_url}', "-o", $DestPath, $curUrl)
            $global:LASTEXITCODE = 0
            $metaLines = @(& $CurlExe @curlArgs)
            $exitCode = $LASTEXITCODE
            $statusCode = 0
            if ($metaLines.Count -ge 1) {
                [void][int]::TryParse(($metaLines[0] + "").Trim(), [ref]$statusCode)
            }
            if ($exitCode -ne 0) {
                if (Test-Path -LiteralPath $DestPath) {
                    Remove-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue
                }
                if ($exitCode -eq 63) {
                    return $false
                }
                if ($exitCode -eq 22) {
                    if ($statusCode -eq 408 -or $statusCode -eq 429 -or ($statusCode -ge 500 -and $statusCode -le 599)) {
                        $retryable = $true
                    } else {
                        return $false
                    }
                } else {
                    $retryable = $true
                }
                break
            }
            $redirUrl = if ($metaLines.Count -ge 2) { ($metaLines[1] + "").TrimEnd("`r", "`n") } else { "" }
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                if ($hop -ge 5) {
                    Die "too many redirects while downloading from $expectedHost"
                }
                if ([string]::IsNullOrWhiteSpace($redirUrl) -or ($redirUrl -match '[\s\x00-\x1f]')) {
                    Die "invalid redirect URL while downloading from $expectedHost"
                }
                $nextUri = $null
                if (-not [System.Uri]::TryCreate($redirUrl, [System.UriKind]::Absolute, [ref]$nextUri)) {
                    Die "invalid redirect URL while downloading from $expectedHost"
                }
                if ($nextUri.Scheme -ne "https" -or -not [string]::IsNullOrEmpty($nextUri.UserInfo)) {
                    Die "refusing non-HTTPS or credentialed redirect target"
                }
                if (-not (Test-AllowedRedirectHost -ExpectedHost $expectedHost -GotHost $nextUri.Host)) {
                    Die "refusing redirect to untrusted host $($nextUri.Host)"
                }
                if ($origUri.IsDefaultPort) {
                    if (-not $nextUri.IsDefaultPort) {
                        Die "refusing redirect to non-default port $($nextUri.Port) on $($nextUri.Host)"
                    }
                } elseif ($nextUri.Port -ne $origUri.Port) {
                    Die "refusing redirect to unexpected port $($nextUri.Port) on $($nextUri.Host)"
                }
                $curUrl = $nextUri.OriginalString
                continue
            }
            if ($statusCode -eq 200) {
                if (-not (Test-Path -LiteralPath $DestPath)) { return $false }
                $fi = Get-Item -LiteralPath $DestPath -ErrorAction Stop
                if ($fi.Length -le 0 -or $fi.Length -gt $MaxBytes) {
                    Remove-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue
                    return $false
                }
                return $true
            }
            if ($statusCode -eq 408 -or $statusCode -eq 429 -or ($statusCode -ge 500 -and $statusCode -le 599)) {
                $retryable = $true
                break
            }
            return $false
        }
        if (-not $retryable -or $attempt -ge $DownloadMaxAttempts) {
            return $false
        }
        [Console]::Error.WriteLine("  download stalled or interrupted (attempt $attempt/$DownloadMaxAttempts); retrying with a fresh connection...")
        Start-Sleep -Seconds $attempt
    }
    return $false
}

function Test-IsReparsePoint([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-SafeTargetPaths([string]$TargetDir) {
    if (Test-IsReparsePoint $TargetDir) {
        Die "refusing to install into symlink or reparse-point directory: $TargetDir"
    }
    if (Test-Path -LiteralPath $TargetDir) {
        $dirItem = Get-Item -LiteralPath $TargetDir -Force -ErrorAction Stop
        if (-not $dirItem.PSIsContainer) {
            Die "install path exists and is not a directory: $TargetDir"
        }
    }
    $targets = @("hogman.exe", "hogman-hostd.exe")
    foreach ($name in $targets) {
        $p = Join-Path $TargetDir $name
        if (Test-IsReparsePoint $p) {
            Die "refusing to overwrite symlink or reparse-point binary: $p"
        }
        if (Test-Path -LiteralPath $p) {
            $fi = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            if ($fi.PSIsContainer) {
                Die "target binary path is a directory: $p"
            }
        }
    }
}

function Test-HogmanNoService {
    $raw = $env:HOGMAN_NO_SERVICE
    if ([string]::IsNullOrWhiteSpace($raw)) { return $false }
    $norm = $raw.Trim().ToLowerInvariant()
    return ($norm -ne "0" -and $norm -ne "false" -and $norm -ne "no")
}

function Get-ScheduledTaskState([string]$TaskName) {
    $shortName = $TaskName.TrimStart('\')
    $getTaskCmd = Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue
    if ($getTaskCmd) {
        try {
            $task = Get-ScheduledTask -TaskPath '\' -TaskName $shortName -ErrorAction Stop
            $st = $task.State
            $isRunning = (($st.ToString() -ceq 'Running') -or ([int]$st -eq 4))
            return @{ Installed = $true; Running = $isRunning }
        } catch {
            if ($_.CategoryInfo -and ($_.CategoryInfo.Category -ceq 'ObjectNotFound')) {
                return @{ Installed = $false; Running = $false }
            }
            # Fall through to COM Schedule.Service if ScheduledTasks CIM module failed.
        }
    }
    try {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $folder = $svc.GetFolder("\")
        try {
            $comTask = $folder.GetTask($shortName)
            # TASK_STATE_RUNNING == 4 in Windows Task Scheduler COM API (locale-independent).
            return @{ Installed = $true; Running = ([int]$comTask.State -eq 4) }
        } catch [System.IO.FileNotFoundException] {
            return @{ Installed = $false; Running = $false }
        } catch {
            $hr = $_.Exception.HResult
            # 0x80070002 (ERROR_FILE_NOT_FOUND) / 0x80070003 (ERROR_PATH_NOT_FOUND)
            if ($hr -eq -2147024894 -or $hr -eq -2147024893) {
                return @{ Installed = $false; Running = $false }
            }
            throw
        }
    } catch {
        Die "cannot determine Scheduled Task state for ${TaskName}: $($_.Exception.Message)"
    }
}

function Retire-LegacyUserHostd {
    $schtasksCmd = Get-Command schtasks.exe -ErrorAction SilentlyContinue
    $schtasksExe = if ($schtasksCmd) { $schtasksCmd.Source } else { "" }

    $daemonState = Get-ScheduledTaskState -TaskName "\HogmanDaemon"
    $hostdState = Get-ScheduledTaskState -TaskName "\HogmanHostd"

    if ($hostdState.Installed -or $hostdState.Running) {
        if ([string]::IsNullOrEmpty($schtasksExe)) {
            Die "schtasks.exe is unavailable; cannot stop legacy Scheduled Task \HogmanHostd"
        }
        $global:LASTEXITCODE = 0
        & $schtasksExe /End /TN "\HogmanHostd" 2>&1 | Out-Null

        # Wait up to 5s (25 x 200ms) for schtasks /End drain before failing closed.
        $stillRunning = $false
        for ($i = 0; $i -le $EndWaitAttempts; $i++) {
            $postEnd = Get-ScheduledTaskState -TaskName "\HogmanHostd"
            $stillRunning = [bool]$postEnd.Running
            if (-not $stillRunning) {
                break
            }
            if ($i -lt $EndWaitAttempts) {
                Start-Sleep -Milliseconds $EndWaitIntervalMs
            }
        }
        if ($stillRunning) {
            Die "legacy Scheduled Task \HogmanHostd is still running after schtasks /End; stop it manually before re-running the installer"
        }

        $global:LASTEXITCODE = 0
        $delOut = (& $schtasksExe /Delete /TN "\HogmanHostd" /F 2>&1) | Out-String
        $delExit = $LASTEXITCODE

        $postDel = Get-ScheduledTaskState -TaskName "\HogmanHostd"
        if ($delExit -ne 0 -and ($postDel.Running -or $postDel.Installed)) {
            Die "failed deleting legacy Scheduled Task \HogmanHostd: $($delOut.Trim())"
        }
        if ($postDel.Running -or $postDel.Installed) {
            Die "legacy Scheduled Task \HogmanHostd is still active or installed after schtasks /Delete; stop and remove it manually before re-running the installer"
        }
        Say "  retired: stopped and removed legacy Scheduled Task \HogmanHostd"
    }

    return @{
        HostdWasInstalled  = [bool]$hostdState.Installed
        HostdWasRunning    = [bool]$hostdState.Running
        DaemonWasInstalled = [bool]$daemonState.Installed
        DaemonWasRunning   = [bool]$daemonState.Running
    }
}

function New-RandomHexSuffix([int]$ByteCount = 8) {
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Remove-StaleBackupBinaries([string]$TargetDir, [string]$BackupPrefix = ".hogman-old-") {
    if ([string]::IsNullOrWhiteSpace($TargetDir) -or -not (Test-Path -LiteralPath $TargetDir) -or (Test-IsReparsePoint $TargetDir)) {
        return
    }
    try {
        $items = @(Get-ChildItem -LiteralPath $TargetDir -Force -ErrorAction SilentlyContinue)
        foreach ($item in $items) {
            if ($null -eq $item -or $item.PSIsContainer) { continue }
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($item.Name.StartsWith($BackupPrefix, [System.StringComparison]::OrdinalIgnoreCase) -and $item.Name.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase)) {
                try { Remove-Item -LiteralPath $item.FullName -Force -ErrorAction SilentlyContinue } catch {}
            }
        }
    } catch {}
}

function Remove-StaleSiblingHostd([string]$TargetDir) {
    if (Test-IsReparsePoint $TargetDir) {
        Die "refusing to modify symlink or reparse-point directory: $TargetDir"
    }
    $stalePath = Join-Path $TargetDir "hogman-hostd.exe"
    if (Test-IsReparsePoint $stalePath) {
        Die "refusing to remove symlink or reparse-point legacy binary: $stalePath"
    }
    if (Test-Path -LiteralPath $stalePath) {
        $fi = Get-Item -LiteralPath $stalePath -Force -ErrorAction Stop
        if ($fi.PSIsContainer) {
            Die "legacy binary path is a directory: $stalePath"
        }
        Remove-Item -LiteralPath $stalePath -Force -ErrorAction Stop
        Say "  retired: removed stale legacy binary $stalePath"
    }
}

function Install-StagedBinary([string]$SourceBin, [string]$TargetPath, [string]$BackupPrefix = ".hogman-old-") {
    $targetDir = Split-Path -Parent $TargetPath
    if (Test-IsReparsePoint $targetDir) {
        Die "refusing to install into symlink or reparse-point directory: $targetDir"
    }
    if (Test-IsReparsePoint $TargetPath) {
        Die "refusing to overwrite symlink or reparse-point binary: $TargetPath"
    }
    Remove-StaleBackupBinaries -TargetDir $targetDir -BackupPrefix $BackupPrefix
    $stagePath = Join-Path $targetDir (".hogman.tmp." + (New-RandomHexSuffix 8) + ".exe")
    $moved = $false
    try {
        Copy-Item -LiteralPath $SourceBin -Destination $stagePath -Force
        if (Test-IsReparsePoint $TargetPath) {
            Die "refusing to overwrite symlink or reparse-point binary: $TargetPath"
        }
        try {
            Move-Item -LiteralPath $stagePath -Destination $TargetPath -Force
            $moved = $true
        } catch {
            # On Windows a running binary cannot be overwritten in place,
            # but it can be renamed aside to a random sibling backup before moving the new binary in.
            if (-not (Test-Path -LiteralPath $TargetPath)) {
                throw
            }
            if (Test-IsReparsePoint $TargetPath) {
                Die "refusing to replace symlink or reparse-point binary: $TargetPath"
            }
            $oldPath = Join-Path $targetDir ($BackupPrefix + (New-RandomHexSuffix 8) + ".exe")
            if (Test-IsReparsePoint $oldPath) {
                Die "refusing to replace symlink backup path: $oldPath"
            }
            Move-Item -LiteralPath $TargetPath -Destination $oldPath -Force
            try {
                Move-Item -LiteralPath $stagePath -Destination $TargetPath -Force
                $moved = $true
            } catch {
                $moveErr = $_.Exception.Message
                try {
                    Move-Item -LiteralPath $oldPath -Destination $TargetPath -Force
                } catch {
                    $rbErr = $_.Exception.Message
                    Die "failed installing staged binary into '$TargetPath' ($moveErr) AND rollback from backup '$oldPath' failed ($rbErr); restore '$oldPath' manually"
                }
                Die "failed installing staged binary into '$TargetPath' ($moveErr); restored previous binary from '$oldPath'"
            }
            try { Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue } catch {}
        }
        Remove-StaleBackupBinaries -TargetDir $targetDir -BackupPrefix $BackupPrefix
    } finally {
        if (-not $moved -and (Test-Path -LiteralPath $stagePath)) {
            try { Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function Get-HogmanStateDir {
    if (-not [string]::IsNullOrWhiteSpace($env:HOGMAN_STATE_DIR)) {
        return $env:HOGMAN_STATE_DIR.Trim()
    }
    if (-not [string]::IsNullOrWhiteSpace($env:XDG_STATE_HOME)) {
        return (Join-Path $env:XDG_STATE_HOME.Trim() "hogman")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:HOME)) {
        return (Join-Path $env:HOME.Trim() ".hogman")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        return (Join-Path $env:LOCALAPPDATA.Trim() "hogman")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        return (Join-Path $env:USERPROFILE.Trim() ".hogman")
    }
    return ""
}

function Update-NativeHostBinaryIfPresent([string]$SourceBin) {
    $stateDir = Get-HogmanStateDir
    if ([string]::IsNullOrWhiteSpace($stateDir) -or (Test-IsReparsePoint $stateDir)) {
        return
    }
    $nativeBinDir = Join-Path $stateDir "bin"
    if (-not (Test-Path -LiteralPath $nativeBinDir) -or (Test-IsReparsePoint $nativeBinDir)) {
        return
    }
    $nativeHostPath = Join-Path $nativeBinDir "hogman-native-host.exe"
    if (-not (Test-Path -LiteralPath $nativeHostPath) -or (Test-IsReparsePoint $nativeHostPath)) {
        return
    }
    $fi = Get-Item -LiteralPath $nativeHostPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $fi -or $fi.PSIsContainer) {
        return
    }
    try {
        Remove-StaleBackupBinaries -TargetDir $nativeBinDir -BackupPrefix ".hogman-native-host-old-"
        Install-StagedBinary -SourceBin $SourceBin -TargetPath $nativeHostPath -BackupPrefix ".hogman-old-"
        Say "  updated: refreshed $nativeHostPath"
    } catch {
        [Console]::Error.WriteLine("Warning: failed refreshing $nativeHostPath ($($_.Exception.Message)); run 'hogman browser-setup' manually.")
    }
}

function Add-DirToUserPath([string]$DirPath) {
    $normTarget = $DirPath.TrimEnd('\').ToLowerInvariant()
    $currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($null -eq $currentUserPath) { $currentUserPath = "" }
    $entries = @($currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.Trim().TrimEnd('\').ToLowerInvariant() -eq $normTarget) {
            $alreadyPresent = $true
            break
        }
    }
    if (-not $alreadyPresent) {
        $newUserPath = if ([string]::IsNullOrWhiteSpace($currentUserPath)) {
            $DirPath
        } else {
            $currentUserPath.TrimEnd(';') + ";" + $DirPath
        }
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        Say "Added $DirPath to your User PATH."
    }

    $sessionEntries = @(($env:Path + "").Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.Trim().TrimEnd('\').ToLowerInvariant() -eq $normTarget) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:Path = if ([string]::IsNullOrWhiteSpace($env:Path)) { $DirPath } else { "$DirPath;$env:Path" }
    }
}

function Invoke-HogmanInstall([string]$VersionArg, [string]$BinDirArg, [bool]$NoPathArg, [bool]$ServerArg) {
    if ($ServerArg) {
        Say "note: -Server is no longer needed; hosting is now built into the single hogman binary."
    }
    $curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
    if (-not $curlCmd) {
        Die "curl.exe is required (included in Windows 10 1803+ and Windows 11)"
    }
    $curlExe = $curlCmd.Source

    $arch = Get-HogmanWindowsArch

    $versionTag = if ($null -ne $VersionArg) { $VersionArg.Trim() } else { "" }
    if (-not [string]::IsNullOrEmpty($versionTag)) {
        if (-not (Test-ValidVersionTag $versionTag)) {
            Die "invalid -Version '$versionTag' (expected V2 SemVer tag like v0.2.1 or v0.2.1-rc.1)"
        }
    }

    $targetDir = if ($null -ne $BinDirArg) { $BinDirArg.Trim() } else { "" }
    if ([string]::IsNullOrEmpty($targetDir)) {
        $localAppData = $env:LOCALAPPDATA
        if ([string]::IsNullOrWhiteSpace($localAppData)) {
            $homeDir = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $env:USERPROFILE } else { $HOME }
            if ([string]::IsNullOrWhiteSpace($homeDir)) {
                Die "could not determine LOCALAPPDATA or USERPROFILE; pass -BinDir explicitly"
            }
            $localAppData = Join-Path $homeDir "AppData\Local"
        }
        $hogmanRoot = Join-Path $localAppData "Hogman"
        if (Test-IsReparsePoint $hogmanRoot) {
            Die "refusing to install under symlink or reparse-point directory: $hogmanRoot"
        }
        $targetDir = Join-Path $hogmanRoot "bin"
    } else {
        if ($targetDir -match '[\r\n\x00-\x1f]') {
            Die "-BinDir contains invalid control characters"
        }
    }
    $targetDir = $targetDir.TrimEnd('\', '/')
    if ([string]::IsNullOrWhiteSpace($targetDir)) {
        Die "-BinDir must be a valid directory path"
    }

    Assert-SafeTargetPaths -TargetDir $targetDir

    if ([string]::IsNullOrEmpty($versionTag)) {
        $baseUrl = "$HogmanReleasesBaseUrl/latest/download"
        $releaseLabel = "latest"
    } else {
        $baseUrl = "$HogmanReleasesBaseUrl/download/$versionTag"
        $releaseLabel = $versionTag
    }

    Say "Installing Hogman ($releaseLabel) for windows/$arch into $targetDir"

    $tmpRoot = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
    $tmpDir = Join-Path $tmpRoot ("hogman-install-" + [System.IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        # 1. Fetch and verify hogman-SHA256SUMS + domain-separated Ed25519 signature.
        $sumsPath = Join-Path $tmpDir "hogman-SHA256SUMS"
        $sumsSigPath = Join-Path $tmpDir "hogman-SHA256SUMS.sig"
        if (-not (Invoke-PinnedCurlDownload -CurlExe $curlExe -Url "$baseUrl/hogman-SHA256SUMS" -DestPath $sumsPath -MaxBytes $MaxManifestBytes -TimeoutSec 60)) {
            Die "failed downloading hogman-SHA256SUMS from $baseUrl"
        }
        if (-not (Invoke-PinnedCurlDownload -CurlExe $curlExe -Url "$baseUrl/hogman-SHA256SUMS.sig" -DestPath $sumsSigPath -MaxBytes $MaxSigBytes -TimeoutSec 60)) {
            Die "failed downloading hogman-SHA256SUMS.sig from $baseUrl"
        }
        if (-not (Test-DomainEd25519File -PemKeys $HogmanReleaseEd25519PubKeysPEM -Domain "hogman-client-release-v2" -PayloadPath $sumsPath -SigPath $sumsSigPath -MaxBytes $MaxManifestBytes)) {
            Die "Ed25519 release signature verification failed for hogman-SHA256SUMS; refusing to install"
        }

        $hdrs = Parse-ManifestHeaders -SumsPath $sumsPath
        $manifestVer = $hdrs.Version
        $manifestSerial = $hdrs.Serial
        if (-not [string]::IsNullOrEmpty($versionTag)) {
            $wantVer = $versionTag.Substring(1)
            if ($manifestVer -cne $wantVer) {
                Die "signed release manifest version ($manifestVer) does not match requested -Version ($versionTag)"
            }
        }
        Say "  verified: release signature matches pinned release key (v$manifestVer, serial $manifestSerial)"

        # 2. On default latest installs, ALSO require and verify hogman-PROMOTION
        #    against the dedicated pinned promotion Ed25519 key (R2-C1).
        if ([string]::IsNullOrEmpty($versionTag)) {
            $promoPath = Join-Path $tmpDir "hogman-PROMOTION"
            $promoSigPath = Join-Path $tmpDir "hogman-PROMOTION.sig"
            if (-not (Invoke-PinnedCurlDownload -CurlExe $curlExe -Url "$baseUrl/hogman-PROMOTION" -DestPath $promoPath -MaxBytes $MaxPromotionBytes -TimeoutSec 60)) {
                Die "failed downloading hogman-PROMOTION (refusing unpromoted latest release)"
            }
            if (-not (Invoke-PinnedCurlDownload -CurlExe $curlExe -Url "$baseUrl/hogman-PROMOTION.sig" -DestPath $promoSigPath -MaxBytes $MaxSigBytes -TimeoutSec 60)) {
                Die "failed downloading hogman-PROMOTION.sig (refusing unpromoted latest release)"
            }
            if (-not (Test-DomainEd25519File -PemKeys $HogmanPromotionEd25519PubKeysPEM -Domain "hogman-client-promote-v2" -PayloadPath $promoPath -SigPath $promoSigPath -MaxBytes $MaxPromotionBytes)) {
                Die "Ed25519 promotion signature verification failed for hogman-PROMOTION; refusing to install"
            }

            $promo = Parse-PromotionStatement -PromoPath $promoPath
            $actualSumsSha = Get-FileSHA256Hex -Path $sumsPath
            if ($promo["sha256sums_sha256"] -cne $actualSumsSha) {
                Die "hogman-PROMOTION sha256sums_sha256 mismatch (promotion=$($promo["sha256sums_sha256"]), manifest=$actualSumsSha)"
            }
            if ($promo["version"] -cne "v$manifestVer") {
                Die "hogman-PROMOTION version ($($promo["version"])) does not match manifest version (v$manifestVer)"
            }
            if ($promo["serial"] -cne $manifestSerial) {
                Die "hogman-PROMOTION serial ($($promo["serial"])) does not match manifest serial ($manifestSerial)"
            }
            Say "  verified: promotion signature matches dedicated promotion key"
        }

        # 3. Extract expected SHA-256 checksum strictly from verified hogman-SHA256SUMS.
        $cliAsset = "hogman-windows-$arch.exe"
        $cliSha = Parse-ExpectedSHA256 -SumsPath $sumsPath -TargetFile $cliAsset
        if ([string]::IsNullOrWhiteSpace($cliSha)) {
            Die "release v$manifestVer does not include $cliAsset"
        }

        $showProgress = $false
        if ($env:TERM -ne "dumb") {
            try { $showProgress = -not [Console]::IsErrorRedirected } catch { $showProgress = $false }
        }

        # 4. Download and SHA-256-verify the single hogman binary before touching services or files.
        $cliTmp = Join-Path $tmpDir $cliAsset
        Say "  downloading $cliAsset ..."
        if (-not (Invoke-PinnedCurlDownload -CurlExe $curlExe -Url "$baseUrl/$cliAsset" -DestPath $cliTmp -MaxBytes $MaxBinaryBytes -TimeoutSec 300 -ShowProgress:$showProgress)) {
            Die "failed downloading $cliAsset from $baseUrl"
        }
        $cliGot = Get-FileSHA256Hex -Path $cliTmp
        if ($cliGot -cne $cliSha) {
            Die "SHA-256 mismatch for $cliAsset (expected $cliSha, got $cliGot); refusing to install"
        }
        Say "  verified: $cliAsset SHA-256 matches"

        # 5. Prepare target directory and execute exact single-binary cutover order (S6, #5413):
        #    Step 1: Stop and delete legacy \HogmanHostd Scheduled Task FIRST (fail closed if still running).
        #    Step 2: Remove stale regular-file sibling hogman-hostd.exe (refusing symlinks/reparse points).
        #    Step 3: Atomically install hogman.exe and start/restart unified daemon if previously active.
        Assert-SafeTargetPaths -TargetDir $targetDir
        if (-not (Test-Path -LiteralPath $targetDir)) {
            New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
        }
        Assert-SafeTargetPaths -TargetDir $targetDir

        $cutover = Retire-LegacyUserHostd
        Remove-StaleSiblingHostd -TargetDir $targetDir

        $cliDest = Join-Path $targetDir "hogman.exe"
        Install-StagedBinary -SourceBin $cliTmp -TargetPath $cliDest

        # 6. Verify installed binary execution, refresh native-host copy if present, and
        #    start/restart unified daemon if previously installed or active.
        $global:LASTEXITCODE = 0
        $cliVerOut = (& $cliDest --version) | Out-String
        if ($LASTEXITCODE -ne 0) {
            Die "installed $cliDest failed --version check (exit $LASTEXITCODE)"
        }
        Say "Installed: $cliDest ($($cliVerOut.Trim()))"

        Update-NativeHostBinaryIfPresent -SourceBin $cliTmp

        if ($cutover.HostdWasRunning -or $cutover.HostdWasInstalled -or $cutover.DaemonWasRunning -or $cutover.DaemonWasInstalled) {
            if (Test-HogmanNoService) {
                Say "Skipped starting unified hogman daemon service (HOGMAN_NO_SERVICE is set)."
            } else {
                $svcAction = if ($cutover.DaemonWasInstalled -and $cutover.DaemonWasRunning) {
                    "restart"
                } elseif ($cutover.DaemonWasInstalled) {
                    "start"
                } else {
                    "install"
                }
                Say "Starting unified hogman daemon service (hogman service $svcAction)..."
                $global:LASTEXITCODE = 0
                & $cliDest service $svcAction
                if ($LASTEXITCODE -eq 0) {
                    Say "Unified hogman daemon service is active."
                } else {
                    [Console]::Error.WriteLine("Warning: hogman service $svcAction failed; run `"$cliDest`" service $svcAction manually.")
                }
            }
        }

        # 7. Update User PATH unless -NoPath.
        if (-not $NoPathArg) {
            Add-DirToUserPath -DirPath $targetDir
        }

        # 8. Next steps.
        Say ""
        Say "Next steps:"
        Say "  Create a new pen:             hogman init --pen <name> --handle <you>"
        Say "  Join an existing pen:         hogman knock"
        Say "  Join as an always-on server:  hogman knock --server"
        Say "  (Joining prompts for a door key from 'hogman open'; owner confirms with 'hogman approve'.)"
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            try { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

$runExitCode = 0
try {
    Invoke-HogmanInstall -VersionArg $Version -BinDirArg $BinDir -NoPathArg ([bool]$NoPath) -ServerArg ([bool]$Server)
} catch [System.OperationCanceledException] {
    [Console]::Error.WriteLine("")
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    $runExitCode = 1
}
$global:LASTEXITCODE = $runExitCode
# Only call `exit` when executed as a standalone .ps1 file; calling `exit` inside
# `irm ... | iex` would close the user's interactive PowerShell window.
if (-not [string]::IsNullOrEmpty($PSCommandPath)) {
    exit $runExitCode
}
