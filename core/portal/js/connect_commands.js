// Pure command builders for the portal "Connect a machine" flow (`hogman connect`).
// Every pen starts Pen-Locked by default on the owner's first device, so machine
// setup codes are minted natively by `hogman connect-code` on the owner's computer
// (never by the hosted web portal) and pasted at a hidden prompt on the target
// machine (`hogman connect`), followed by interactive 6-digit verification via
// `hogman approve` and `hogman approve-site` (never pre-filling `--sas`).

import { isSafeHost } from './share_commands.js';

export const CONNECT_EXPLAINER =
  'Your pen is locked to your owner key on this computer \u2014 Hogman\u2019s servers never hold it. Connecting another computer takes three quick steps:';

const DIRECT_DOWNLOAD_SPECS = {
  unix: [
    { label: 'macOS (Apple Silicon)', filename: 'hogman-Darwin-arm64', downloadAs: 'hogman' },
    { label: 'macOS (Intel)', filename: 'hogman-Darwin-x86_64', downloadAs: 'hogman' },
    { label: 'Linux (x64)', filename: 'hogman-Linux-x86_64', downloadAs: 'hogman' },
    { label: 'Linux (ARM64)', filename: 'hogman-Linux-aarch64', downloadAs: 'hogman' },
  ],
  win: [
    { label: 'Windows (x64)', filename: 'hogman-windows-amd64.exe', downloadAs: 'hogman.exe' },
    { label: 'Windows (ARM64)', filename: 'hogman-windows-arm64.exe', downloadAs: 'hogman.exe' },
  ],
};

const PEN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function extractSafeGateHost({ host = '', loginServer = '' } = {}) {
  const rawHost = String(host || '').trim();
  if (rawHost) {
    return isSafeHost(rawHost) ? rawHost : '';
  }
  const rawURL = String(loginServer || '').trim();
  if (!rawURL) return '';
  try {
    const u = new URL(rawURL);
    if (u.protocol !== 'https:') return '';
    return isSafeHost(u.host) ? u.host : '';
  } catch {
    return '';
  }
}

export function buildDirectDownloads({ host = '', loginServer = '', os = 'unix' } = {}) {
  const safeHost = extractSafeGateHost({ host, loginServer });
  if (!safeHost) {
    return { ok: false, baseUrl: '', sumsUrl: '', items: [] };
  }
  const baseUrl = `https://${safeHost}/join/dl`;
  const specs = os === 'win' ? DIRECT_DOWNLOAD_SPECS.win : DIRECT_DOWNLOAD_SPECS.unix;
  return {
    ok: true,
    baseUrl,
    sumsUrl: `${baseUrl}/SHA256SUMS`,
    items: specs.map(s => ({
      label: s.label,
      filename: s.filename,
      downloadAs: s.downloadAs,
      url: `${baseUrl}/${s.filename}`,
    })),
  };
}

export function buildConnectFlow({
  pen = '',
  localOS = 'unix',
  targetOS = 'unix',
  host = '',
  loginServer = '',
} = {}) {
  if (host !== '') {
    const h = String(host).trim();
    if (!isSafeHost(h)) {
      throw new Error(`invalid host: ${h}`);
    }
  }
  const cleanPen = String(pen || '').trim().toLowerCase();
  const penFlag = cleanPen && PEN_LABEL_RE.test(cleanPen) ? ` --pen ${cleanPen}` : '';
  const localWin = localOS === 'win';
  const targetWin = targetOS === 'win';

  const step1Cmd = localWin
    ? `& "$env:USERPROFILE\\hogman.exe" connect-code${penFlag}`
    : `~/hogman connect-code${penFlag}`;

  const step2Cmd = targetWin
    ? '& "$env:USERPROFILE\\hogman.exe" connect'
    : '~/hogman connect';

  const step1Hint = localWin
    ? 'Run this in PowerShell on this computer to print a one-time setup code (treat it like a password).'
    : 'Run this in Terminal on this computer to print a one-time setup code (treat it like a password).';

  const step2Hint = targetWin
    ? 'Open PowerShell on that machine, run this command, and paste the setup code from Step 1 when asked (input stays hidden).'
    : 'Open Terminal (or SSH) on that machine, run this command, and paste the setup code from Step 1 when asked (input stays hidden). If you downloaded hogman directly, run chmod +x hogman && ./hogman connect.';

  const downloads = buildDirectDownloads({ host, loginServer, os: targetOS });
  const safeHost = extractSafeGateHost({ host, loginServer });
  let installCmd = '';
  if (safeHost) {
    installCmd = targetWin
      ? `$s = curl.exe -fsS 'https://${safeHost}/start.ps1' | Out-String; if ($LASTEXITCODE -eq 0) { & ([scriptblock]::Create($s)) -InstallOnly }`
      : `curl -fsS https://${safeHost}/start | sh -s -- --install-only`;
  }

  const step3Note =
    'That machine will show a 6-digit verification code and two short commands (hogman approve and hogman approve-site) to run back on this computer. Confirm the 6-digit code matches, and its browser control panel will appear under Shared in this pen.';

  return {
    ok: true,
    explainer: CONNECT_EXPLAINER,
    step1Cmd,
    step1Hint,
    installCmd,
    step2Cmd,
    step2Hint,
    step3Note,
    downloads,
  };
}
