// Pure invite/device link parsing and shell command builders for /join.
// Imported in the browser and directly by CI/Node tests.

const SAFE_TOKEN_RE = /^[a-zA-Z0-9._-]+$/;
const SAFE_HOST_RE = /^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$/;
const SAFE_POSIX_BARE_RE = /^[a-zA-Z0-9._/@:+-]+$/;

export function isSafeHost(raw) {
  const s = String(raw ?? '');
  return SAFE_HOST_RE.test(s) && !s.includes('..');
}

function assertSafeHost(host) {
  const s = String(host ?? '');
  if (!isSafeHost(s)) {
    throw new Error(`invalid host: ${s}`);
  }
  return s;
}
const PEN_CODE_ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz';
const PEN_CODE_LENGTH = 12;
const HOSTED_GATE_SUFFIX = '.gate.hogman.network';

export function quotePosixLiteral(raw) {
  return `'${String(raw).replaceAll("'", "'\\''")}'`;
}

export function quotePosixArg(raw, { expandTilde = false } = {}) {
  const s = String(raw);
  if (expandTilde) {
    if (s === '~' || s === '~/') return '"$HOME"';
    if (s.startsWith('~/')) {
      const rest = s.slice(2);
      if (SAFE_POSIX_BARE_RE.test(rest) && !rest.startsWith('~')) {
        return `~/${rest}`;
      }
      return `~/${quotePosixLiteral(rest)}`;
    }
  }
  if (s && SAFE_POSIX_BARE_RE.test(s) && !s.startsWith('~')) {
    return s;
  }
  return quotePosixLiteral(s);
}

// PowerShell treats ASCII ' (U+0027) AND Unicode curly single quotes
// (U+2018, U+2019, U+201A, U+201B) as single-quote string delimiters.
// Double every one of them by itself so Smart Quotes cannot break out.
const PS_SINGLE_QUOTE_RE = /['\u2018\u2019\u201A\u201B]/g;

function escapePowerShellSingleQuoted(raw) {
  return String(raw).replace(PS_SINGLE_QUOTE_RE, m => m + m);
}

export function quotePowerShellArg(raw, { expandTilde = false } = {}) {
  const s = String(raw);
  if (expandTilde) {
    if (s === '~' || s === '~/' || s === '~\\') return '$HOME';
    if (s.startsWith('~/') || s.startsWith('~\\')) {
      const rest = s.slice(2).replaceAll('/', '\\');
      return `($HOME + '\\${escapePowerShellSingleQuoted(rest)}')`;
    }
  }
  return `'${escapePowerShellSingleQuoted(s)}'`;
}

export function compactLinkArg(host, cleanLink) {
  const prefix = `https://${host}/join#`;
  if (typeof cleanLink === 'string' && cleanLink.startsWith(prefix)) {
    const frag = cleanLink.slice(prefix.length);
    if (frag && !frag.includes("'")) return frag;
  }
  return cleanLink;
}

export function canonicalizePenCode(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  let out = '';
  for (const ch of s) {
    if (ch === '-' || ch === '\u2013' || ch === '\u2014') continue;
    if (ch.length !== 1 || ch.charCodeAt(0) > 0x7f) return '';
    let c = ch.toLowerCase();
    if (c === 'o') c = '0';
    else if (c === 'i' || c === 'l') c = '1';
    if (!PEN_CODE_ALPHABET.includes(c)) return '';
    if (out.length >= PEN_CODE_LENGTH) return '';
    out += c;
  }
  return out.length === PEN_CODE_LENGTH ? out : '';
}

export function formatPenCode(canonical) {
  if (typeof canonical !== 'string' || canonical.length !== PEN_CODE_LENGTH) {
    return String(canonical ?? '');
  }
  return `${canonical.slice(0, 4)}-${canonical.slice(4, 8)}-${canonical.slice(8, 12)}`;
}

export function shortPenJoin(host, formattedCode) {
  const h = String(host ?? '').trim().toLowerCase();
  if (h.endsWith(HOSTED_GATE_SUFFIX)) {
    const pen = h.slice(0, -HOSTED_GATE_SUFFIX.length);
    if (pen && !pen.includes('.') && !pen.includes(':')) {
      return `${pen}/${formattedCode}`;
    }
  }
  return `${h}/${formattedCode}`;
}

const SAFE_SHORT_CODE_ARG_RE = /^[cdsi]=[0-9a-z-]+$/;

function formatStartLinkArg(linkArg) {
  if (SAFE_SHORT_CODE_ARG_RE.test(linkArg)) return linkArg;
  return quotePosixLiteral(linkArg);
}

export function parseJoinHash(rawHash, host) {
  const hash = String(rawHash || '').replace(/^#/, '');
  const q = new URLSearchParams(hash);
  const t = q.get('t');
  const k = q.get('k');
  const c = q.get('c');
  const d = q.get('d');
  const s = q.get('s');
  const i = q.get('i');
  const fp = q.get('fp');

  if (fp) {
    return {
      ok: false,
      error: 'This link is from an older release and is no longer valid. Ask whoever sent it for a fresh one.',
    };
  }
  const present = Number(Boolean(t)) + Number(Boolean(k)) + Number(Boolean(c))
    + Number(Boolean(d)) + Number(Boolean(s)) + Number(Boolean(i));
  if (present === 0) {
    return {
      ok: false,
      error: 'This link is incomplete. Ask whoever sent it for a fresh one, and copy it whole.',
    };
  }
  if (present > 1) {
    return {
      ok: false,
      error: 'This link is invalid. Ask whoever sent it for a fresh one.',
    };
  }
  if (!isSafeHost(host)) {
    return {
      ok: false,
      error: 'This link contains unexpected characters. Ask whoever sent it for a fresh one.',
    };
  }
  if (c) {
    if (q.get('for') === 'share') {
      return {
        ok: false,
        error: 'A pen code cannot be used as a server setup link. Ask an admin for a server setup link instead.',
      };
    }
    const canon = canonicalizePenCode(c);
    if (!canon) {
      return {
        ok: false,
        error: 'This pen code is invalid or incomplete. Ask an admin for the current pen code.',
      };
    }
    const code = formatPenCode(canon);
    const cleanLink = `https://${host}/join#c=${code}`;
    const shortJoin = shortPenJoin(host, code);
    return { ok: true, kind: 'pen_code', forShare: false, cleanLink, code, shortJoin };
  }
  if (d || s || i) {
    if ((d || i) && q.get('for') === 'share') {
      return {
        ok: false,
        error: 'This setup code is for joining a personal device, not connecting a server.',
      };
    }
    const rawCode = d || s || i;
    const prefix = d ? 'd' : (s ? 's' : 'i');
    const kind = d ? 'device' : (s ? 'share' : 'invite');
    const forShare = Boolean(s);
    const canon = canonicalizePenCode(rawCode);
    if (!canon) {
      return {
        ok: false,
        error: 'This setup code is invalid or incomplete. Ask whoever sent it for a fresh one.',
      };
    }
    const code = formatPenCode(canon);
    const cleanLink = `https://${host}/join#${prefix}=${code}`;
    const shortJoin = shortPenJoin(host, code);
    const fresh = kind === 'device' && q.get('fresh') === '1';
    const out = { ok: true, kind, forShare, cleanLink, code, shortJoin };
    if (fresh) out.fresh = true;
    return out;
  }
  if ((t && !SAFE_TOKEN_RE.test(t)) || (k && !SAFE_TOKEN_RE.test(k))) {
    return {
      ok: false,
      error: 'This link contains unexpected characters. Ask whoever sent it for a fresh one.',
    };
  }

  // A server link (for=share) connects a server via `join --server`;
  // it never joins a personal browsing device.
  const forShare = !t && q.get('for') === 'share';
  const kind = t ? 'invite' : (forShare ? 'share' : 'device');
  const cleanLink = `https://${host}/join#${t ? 't=' + t : 'k=' + k}${forShare ? '&for=share' : ''}`;
  const out = { ok: true, kind, forShare, cleanLink };
  if (kind === 'device' && q.get('fresh') === '1') out.fresh = true;
  return out;
}

export function buildStartCommand(host, cleanLink, args = '') {
  const h = assertSafeHost(host);
  const linkArg = compactLinkArg(h, cleanLink);
  const formatted = formatStartLinkArg(linkArg);
  return `curl -fsS https://${h}/start | sh -s -- ${formatted}${args ? ' ' + args : ''}`;
}

export function buildStartStdinCommand(host, args = '') {
  const h = assertSafeHost(host);
  return `curl -fsS https://${h}/start | sh -s -- --link-stdin${args ? ' ' + args : ''}`;
}

export function buildManualCommand(host, cleanLink, verb = '') {
  const h = assertSafeHost(host);
  const quoted = quotePosixLiteral(cleanLink);
  return `curl -fsS -o hogman "https://${h}/join/dl/hogman-$(uname -s)-$(uname -m)" && chmod +x hogman && ./hogman ${verb}${quoted}`;
}

function formatWinArgToken(tok) {
  if (tok && typeof tok === 'object' && typeof tok.rawPs === 'string') {
    return tok.rawPs;
  }
  return quotePowerShellArg(tok);
}

export function buildWindowsStartCommand(host, cleanLink, args = []) {
  const h = assertSafeHost(host);
  const linkArg = compactLinkArg(h, cleanLink);
  const extra = args.length ? ' ' + args.map(formatWinArgToken).join(' ') : '';
  return `$s = curl.exe -fsS 'https://${h}/start.ps1' | Out-String; if ($LASTEXITCODE -eq 0) { & ([scriptblock]::Create($s)) ${quotePowerShellArg(linkArg)}${extra} }`;
}

export function buildWindowsStartStdinCommand(host, args = []) {
  const h = assertSafeHost(host);
  const extra = args.length ? ' ' + args.map(formatWinArgToken).join(' ') : '';
  return `$s = curl.exe -fsS 'https://${h}/start.ps1' | Out-String; if ($LASTEXITCODE -eq 0) { & ([scriptblock]::Create($s)) -LinkStdin${extra} }`;
}

export function buildWindowsManualCommand(host, cleanLink, verb = '') {
  const h = assertSafeHost(host);
  return `$a = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'arm64' } else { 'amd64' }; curl.exe -fsS -o hogman.exe "https://${h}/join/dl/hogman-windows-$a.exe"; if ($LASTEXITCODE -eq 0) { .\\hogman.exe ${verb}${quotePowerShellArg(cleanLink)} }`;
}

export function buildJoinCommands({
  host,
  cleanLink,
  forShare = false,
}) {
  const hashIdx = String(cleanLink || '').indexOf('#');
  const parsedShort = hashIdx >= 0 ? parseJoinHash(cleanLink.slice(hashIdx), host) : null;
  const shortJoin = parsedShort && parsedShort.ok && parsedShort.shortJoin ? parsedShort.shortJoin : '';
  const verb = forShare ? 'join --server ' : 'join ';

  const out = {
    ok: true,
    errors: {},
    startCmd: buildStartCommand(host, cleanLink, ''),
    startStdinCmd: buildStartStdinCommand(host, ''),
    manualCmd: buildManualCommand(host, cleanLink, verb),
    winStartCmd: buildWindowsStartCommand(host, cleanLink, []),
    winStartStdinCmd: buildWindowsStartStdinCommand(host, []),
    winManualCmd: buildWindowsManualCommand(host, cleanLink, verb),
  };
  if (shortJoin) {
    out.shortJoin = shortJoin;
    out.existingCmd = `~/hogman ${verb}${quotePosixArg(shortJoin)}`;
    out.winExistingCmd = `& "$env:USERPROFILE\\hogman.exe" ${verb}${quotePowerShellArg(shortJoin)}`;
  }
  return out;
}
