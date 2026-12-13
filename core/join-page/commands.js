// Pure invite/device link parsing, share validation, and shell command builders
// for /join and the portal #host builder. Imported in the browser and directly
// by CI/Node tests.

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
const SHARE_NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,3}$/;
const RESERVED_NS_RE = /^ns[0-9]*$/;
const RESERVED_TOP_LABELS = new Set([
  'home', 'ns', 'registrar', 'search', 'nodes', 'www', 'join', 'admin',
]);
const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  '169.254.169.254',
  '169.254.170.2',
  '169.254.169.253',
  '169.254.169.123',
  '100.100.100.200',
  'fd00:ec2::254',
]);
const MAX_NOTE_RUNES = 140;

export function hasControlChars(raw) {
  const s = String(raw ?? '');
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

export function isReservedShareName(name) {
  const labels = String(name || '').split('.');
  for (const l of labels) {
    if (l === '_acme-challenge' || RESERVED_NS_RE.test(l)) return true;
  }
  return RESERVED_TOP_LABELS.has(labels[labels.length - 1]);
}

export function validateShareName(raw) {
  if (hasControlChars(raw)) {
    return { ok: false, error: 'Name cannot contain control characters or line breaks.' };
  }
  const clean = String(raw ?? '').trim().toLowerCase();
  if (!clean) {
    return { ok: false, error: 'Enter a short name, like photos or blog.' };
  }
  if (!SHARE_NAME_RE.test(clean) || clean === 'list' || clean === 'stop') {
    return {
      ok: false,
      error: 'Use lowercase letters, digits, and dashes (like blog or my-notes).',
    };
  }
  if (isReservedShareName(clean)) {
    return {
      ok: false,
      error: `"${clean}" is reserved by the network and can't be used as a share name.`,
    };
  }
  return { ok: true, value: clean };
}

function parseIPv4Octets(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^[0-9]+$/.test(p)) return null;
    if (p.length > 1 && p.startsWith('0')) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isAllowedLANIPv4(octets) {
  const [a, b] = octets;
  if (a === 127) return true;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function isAllowedLANIPv6(host) {
  const h = host.toLowerCase().split('%')[0];
  if (h === '::1' || h === '0:0:0:0:0:0:0:1') return true;
  if (/^(fc|fd)[0-9a-f]{2}:/.test(h)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(h)) return true;
  return false;
}

export function validateShareTarget(raw) {
  if (hasControlChars(raw)) {
    return { ok: false, error: 'Target cannot contain control characters or line breaks.' };
  }
  const value = String(raw ?? '').trim();
  if (!value) {
    return { ok: false, error: 'Enter a port (like 8080), a local/LAN URL, or a folder path.' };
  }
  if (/^[0-9]+$/.test(value)) {
    const port = Number(value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, error: 'Port numbers must be between 1 and 65535.' };
    }
    return { ok: true, value: String(port), kind: 'port' };
  }
  if (value.startsWith('unix://')) {
    const sockPath = value.slice('unix://'.length);
    if (!sockPath.startsWith('/') || sockPath.length < 2) {
      return { ok: false, error: 'unix:// targets must use an absolute socket path (e.g. unix:///run/app/app.sock).' };
    }
    return { ok: true, value, kind: 'unix' };
  }
  if (/^https?:\/\//i.test(value)) {
    let parsed;
    try {
      parsed = new URL(value);
    } catch (_) {
      return { ok: false, error: 'That does not look like a valid http:// or https:// web address.' };
    }
    if (!parsed.hostname) {
      return { ok: false, error: 'Web address is missing a host (e.g. http://192.168.1.40).' };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: 'The share target must not contain credentials.' };
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    if (BLOCKED_METADATA_HOSTS.has(host)) {
      return { ok: false, error: 'Cloud metadata addresses cannot be shared.' };
    }
    const octets = parseIPv4Octets(host);
    if (octets && !isAllowedLANIPv4(octets)) {
      return {
        ok: false,
        error: 'Only local or private LAN addresses can be shared (not public internet IPs).',
      };
    }
    if (host.includes(':') && !isAllowedLANIPv6(host)) {
      return {
        ok: false,
        error: 'Only local or private LAN addresses can be shared (not public internet IPs).',
      };
    }
    return { ok: true, value: value.replace(/\/+$/, ''), kind: 'url' };
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(value)) {
    return { ok: false, error: 'Use a port, an http:// or https:// local/LAN URL, unix:// socket, or a folder path.' };
  }
  if (value.includes('"')) {
    return { ok: false, error: 'Target cannot contain double quotes (").' };
  }
  if (value.startsWith('-')) {
    return { ok: false, error: 'Folder paths starting with "-" must be prefixed with "./" (e.g. ./-folder).' };
  }
  // Normalize trailing backslashes/slashes on non-root folders so Windows
  // PowerShell 5.1 native argv parsing cannot escape a closing quote.
  let folder = value;
  if (/^[a-zA-Z]:[\\/]+$/.test(folder)) {
    return { ok: false, error: 'Choose a subfolder rather than a bare drive root (e.g. C:\\Photos).' };
  }
  if (folder.length > 1 && folder !== '~/' && folder !== '~\\') {
    folder = folder.replace(/[\\/]+$/, '');
    if (!folder) folder = '/';
  }
  if (folder.endsWith('\\')) {
    return { ok: false, error: 'Folder paths cannot end with a trailing backslash (\\).' };
  }
  return { ok: true, value: folder, kind: 'folder' };
}

export function validateShareNote(raw) {
  const s = String(raw ?? '');
  if (hasControlChars(s)) {
    return { ok: false, error: 'Description must be a single line with no control characters.' };
  }
  if (s.includes('"')) {
    return { ok: false, error: 'Description cannot contain double quotes (").' };
  }
  const collapsed = s.trim().replace(/\s+/g, ' ');
  if ([...collapsed].length > MAX_NOTE_RUNES) {
    return { ok: false, error: `Description must be ${MAX_NOTE_RUNES} characters or fewer.` };
  }
  return { ok: true, value: collapsed };
}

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
        error: 'This setup code is for joining a personal device, not sharing a server.',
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

  // A server link (for=share) only puts something in the pen with `share`;
  // it never joins a whole computer.
  const forShare = !t && q.get('for') === 'share';
  const kind = t ? 'invite' : (forShare ? 'share' : 'device');
  const cleanLink = `https://${host}/join#${t ? 't=' + t : 'k=' + k}${forShare ? '&for=share' : ''}`;
  const out = { ok: true, kind, forShare, cleanLink };
  if (kind === 'device' && q.get('fresh') === '1') out.fresh = true;
  return out;
}

export function buildShareArgs({
  name = '',
  target = '',
  privateName = false,
  note = '',
  pen = '',
  allowPlaceholders = false,
} = {}) {
  const errors = {};
  let cleanName = '';
  let placeholderName = false;
  if (!privateName) {
    if (allowPlaceholders && String(name ?? '').trim() === '') {
      placeholderName = true;
    } else {
      const nameRes = validateShareName(name);
      if (!nameRes.ok) errors.name = nameRes.error;
      else cleanName = nameRes.value;
    }
  }
  let targetRes;
  let placeholderTarget = false;
  if (allowPlaceholders && String(target ?? '').trim() === '') {
    placeholderTarget = true;
    targetRes = { ok: true, value: '', kind: 'placeholder' };
  } else {
    targetRes = validateShareTarget(target);
    if (!targetRes.ok) errors.target = targetRes.error;
  }

  const noteRes = validateShareNote(note);
  if (!noteRes.ok) errors.note = noteRes.error;

  const cleanPen = String(pen ?? '').trim();
  if (cleanPen && (!isSafeHost(cleanPen) || hasControlChars(cleanPen))) {
    errors.pen = 'Invalid pen name.';
  }

  if (Object.keys(errors).length > 0) {
    return { ok: false, errors, unixArgs: '', winArgs: [] };
  }

  const expandFolder = targetRes.kind === 'folder';
  const unixParts = ['share'];
  const winArgs = [quotePowerShellArg('share')];

  if (cleanPen) {
    unixParts.push('--pen', quotePosixArg(cleanPen));
    winArgs.push(quotePowerShellArg('--pen'), quotePowerShellArg(cleanPen));
  }
  if (privateName) {
    unixParts.push('--private-name');
    winArgs.push(quotePowerShellArg('--private-name'));
  } else if (placeholderName) {
    unixParts.push('<name>');
    winArgs.push(quotePowerShellArg('<name>'));
  } else {
    unixParts.push(quotePosixArg(cleanName));
    winArgs.push(quotePowerShellArg(cleanName));
  }
  if (placeholderTarget) {
    unixParts.push('<port>');
    winArgs.push(quotePowerShellArg('<port>'));
  } else {
    unixParts.push(quotePosixArg(targetRes.value, { expandTilde: expandFolder }));
    winArgs.push(quotePowerShellArg(targetRes.value, { expandTilde: expandFolder }));
  }

  if (noteRes.value) {
    unixParts.push(`--note=${quotePosixLiteral(noteRes.value)}`);
    winArgs.push(quotePowerShellArg(`--note=${noteRes.value}`));
  }

  return {
    ok: true,
    errors: {},
    normalized: {
      name: cleanName,
      target: targetRes.value,
      targetKind: targetRes.kind,
      privateName: Boolean(privateName),
      note: noteRes.value,
      pen: cleanPen,
      hasPlaceholders: placeholderName || placeholderTarget,
    },
    unixArgs: unixParts.join(' '),
    winArgs,
  };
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

export function buildLocalShareCommands({ name = '', target = '', privateName = false, note = '', pen = '' } = {}) {
  const built = buildShareArgs({ name, target, privateName, note, pen });
  if (!built.ok) {
    return {
      ok: false,
      errors: built.errors,
      unixCmd: '',
      winCmd: '',
    };
  }
  return {
    ok: true,
    errors: {},
    normalized: built.normalized,
    unixCmd: `~/hogman ${built.unixArgs}`,
    winCmd: `& "$env:USERPROFILE\\hogman.exe" ${built.winArgs.join(' ')}`,
  };
}

export function buildJoinCommands({
  host,
  cleanLink,
  forShare = false,
  isWork = false,
  share = null,
  allowPlaceholders = false,
}) {
  const hashIdx = String(cleanLink || '').indexOf('#');
  const parsedShort = hashIdx >= 0 ? parseJoinHash(cleanLink.slice(hashIdx), host) : null;
  const shortJoin = parsedShort && parsedShort.ok && parsedShort.shortJoin ? parsedShort.shortJoin : '';

  if (!forShare) {
    const joinRoleFlag =
      parsedShort && parsedShort.ok && (parsedShort.kind === 'device' || parsedShort.kind === 'device_key')
        ? '--device'
        : (/\/join#[dk]=/i.test(String(cleanLink || '')) ? '--device' : '--member');
    const out = {
      ok: true,
      errors: {},
      startCmd: buildStartCommand(host, cleanLink, ''),
      startStdinCmd: buildStartStdinCommand(host, ''),
      manualCmd: buildManualCommand(host, cleanLink, `join ${joinRoleFlag} `),
      winStartCmd: buildWindowsStartCommand(host, cleanLink, []),
      winStartStdinCmd: buildWindowsStartStdinCommand(host, []),
      winManualCmd: buildWindowsManualCommand(host, cleanLink, `join ${joinRoleFlag} `),
    };
    if (shortJoin) {
      out.shortJoin = shortJoin;
      out.existingCmd = `~/hogman join ${joinRoleFlag} ${quotePosixArg(shortJoin)}`;
      out.winExistingCmd = `& "$env:USERPROFILE\\hogman.exe" join ${joinRoleFlag} ${quotePowerShellArg(shortJoin)}`;
    }
    return out;
  }
  const shareInput = share ?? (isWork
    ? { name: 'cooler-1', target: 'http://192.168.1.40', privateName: false, note: '' }
    : { name: 'blog', target: '8080', privateName: false, note: '' });
  const built = buildShareArgs({ ...shareInput, allowPlaceholders });
  if (!built.ok) {
    return {
      ok: false,
      errors: built.errors,
      startCmd: '',
      startStdinCmd: '',
      manualCmd: '',
      winStartCmd: '',
      winStartStdinCmd: '',
      winManualCmd: '',
    };
  }
  const psArgs = built.winArgs.map(rawPs => ({ rawPs }));
  const winVerb = `${built.winArgs.join(' ')} `;
  const out = {
    ok: true,
    errors: {},
    normalized: built.normalized,
    startCmd: buildStartCommand(host, cleanLink, built.unixArgs),
    startStdinCmd: buildStartStdinCommand(host, built.unixArgs),
    manualCmd: buildManualCommand(host, cleanLink, `${built.unixArgs} `),
    winStartCmd: buildWindowsStartCommand(host, cleanLink, psArgs),
    winStartStdinCmd: buildWindowsStartStdinCommand(host, psArgs),
    winManualCmd: buildWindowsManualCommand(host, cleanLink, winVerb),
    // Never embed the one-time server setup code in CLI argv; read via --link-stdin
    // (masked TTY prompt or piped stdin) instead of --code <secret>.
    existingCmd: `~/hogman ${built.unixArgs} --link-stdin`,
    winExistingCmd: `& "$env:USERPROFILE\\hogman.exe" ${built.winArgs.join(' ')} '--link-stdin'`,
  };
  if (shortJoin) {
    out.shortJoin = shortJoin;
  }
  return out;
}
