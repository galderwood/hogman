// Shared DOM, formatting, clipboard, and URL validation helpers.

export function el(doc, tag, cls, text) {
  const node = doc.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function replaceLinks(doc, container, items, sep) {
  if (!container) return;
  container.replaceChildren();
  items.forEach(([label, href], idx) => {
    if (sep && idx > 0) container.append(doc.createTextNode(sep));
    const a = doc.createElement('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = label;
    container.append(a);
  });
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

export function formatUTCDate(value) {
  if (!value) return '';
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

export function formatUTCTime(value) {
  if (!value) return '';
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '';
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
}

export function relativeTime(iso, nowMs = Date.now()) {
  if (!iso) return '';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return '';
  const diff = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  const days = Math.floor(diff / 86400);
  if (days < 30) return `${days}d ago`;
  return new Date(ms).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export function presenceBadge(doc, online, lastSeen, nowMs = Date.now()) {
  if (typeof online !== 'boolean') return null;
  const span = el(doc, 'span', online ? 'presence online' : 'presence offline');
  const dot = el(doc, 'span', 'presence-dot');
  dot.setAttribute('aria-hidden', 'true');
  span.append(dot);
  if (online) {
    span.append(doc.createTextNode('online'));
  } else {
    const ago = relativeTime(lastSeen, nowMs);
    span.append(doc.createTextNode(ago ? `offline · ${ago}` : 'offline'));
  }
  return span;
}

const copyToastTimers = new WeakMap();
const copyBtnState = new WeakMap();

export function showCopyToast(doc, message, {
  isError = false,
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = id => clearTimeout(id),
  durationMs = isError ? 2500 : 2000,
} = {}) {
  const toast = doc && typeof doc.getElementById === 'function' ? doc.getElementById('copy-toast') : null;
  if (!toast) return;
  const prev = copyToastTimers.get(toast);
  if (prev !== undefined) clearTimer(prev);
  toast.textContent = message;
  if (toast.classList && typeof toast.classList.toggle === 'function') {
    toast.classList.toggle('is-error', Boolean(isError));
  }
  toast.hidden = false;
  const tid = setTimer(() => {
    copyToastTimers.delete(toast);
    toast.hidden = true;
    toast.textContent = '';
    if (toast.classList && typeof toast.classList.remove === 'function') {
      toast.classList.remove('is-error');
    }
  }, durationMs);
  if (tid && typeof tid.unref === 'function') tid.unref();
  copyToastTimers.set(toast, tid);
}

function flashCopyButton(btn, {
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = id => clearTimeout(id),
  btnDurationMs = 1600,
} = {}) {
  if (!btn || typeof btn !== 'object') return;
  const existing = copyBtnState.get(btn);
  const origLabel = existing ? existing.origLabel : btn.textContent;
  if (existing && existing.tid !== undefined) clearTimer(existing.tid);
  btn.textContent = 'Copied';
  const tid = setTimer(() => {
    copyBtnState.delete(btn);
    btn.textContent = origLabel;
  }, btnDurationMs);
  if (tid && typeof tid.unref === 'function') tid.unref();
  copyBtnState.set(btn, { origLabel, tid });
}

export async function copyToClipboard(text, btn, clipboard = globalThis.navigator?.clipboard, opts = {}) {
  const targetDoc = opts.doc || (btn && btn.ownerDocument) || globalThis.document || null;
  try {
    await clipboard.writeText(text);
    flashCopyButton(btn, opts);
    showCopyToast(targetDoc, 'Copied to clipboard', { ...opts, isError: false });
    return true;
  } catch (_) {
    showCopyToast(targetDoc, 'Copy failed', { ...opts, isError: true });
    return false;
  }
}

const SAFE_BARE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SAFE_TLD_RE = /^[a-z][a-z0-9-]{1,62}$/;
const UNSAFE_URL_CHARS_RE = /[\s\u0000-\u001f\u007f-\u009f\p{Cf}]/u;
// Matches Go acmeutil.ValidAdminLabel / state.ValidAdminLabel.
const DASHBOARD_HOST_RE = /^admin-[a-z2-7]{12}$/;

export function isValidHostname(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s.length === 0 || s.length > 253 || !SAFE_BARE_HOSTNAME_RE.test(s)) return false;
  const lastDot = s.lastIndexOf('.');
  if (lastDot < 0) return false;
  return SAFE_TLD_RE.test(s.slice(lastDot + 1));
}

export function safeHttpsURL(raw) {
  if (typeof raw !== 'string' || !raw) return '';
  if (UNSAFE_URL_CHARS_RE.test(raw)) return '';
  if (!/^https:\/\//i.test(raw)) return '';
  const rest = raw.slice('https://'.length);
  const authEnd = rest.search(/[/?#]/);
  const authority = authEnd === -1 ? rest : rest.slice(0, authEnd);
  if (!authority || authority.includes('@') || authority.includes('\\')) return '';
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' || u.username || u.password) return '';
    if (!isValidHostname(u.hostname)) return '';
    return u.href;
  } catch (_) {
    return '';
  }
}

export function isValidHttpsURL(raw) {
  return Boolean(safeHttpsURL(raw));
}

export function isValidDashboardHost(raw) {
  return typeof raw === 'string' && DASHBOARD_HOST_RE.test(raw);
}

export function pensParentZone(zone) {
  if (typeof zone !== 'string' || zone !== zone.trim()) return '';
  const cleanZone = zone.replace(/\.$/, '').toLowerCase();
  if (!isValidHostname(cleanZone)) return '';
  const dot = cleanZone.indexOf('.');
  if (dot <= 0) return '';
  const parent = cleanZone.slice(dot + 1);
  if (!parent.includes('.') || !isValidHostname(parent)) return '';
  return parent;
}

export function buildDashboardURL(dashboardHost, zone) {
  if (!isValidDashboardHost(dashboardHost)) return '';
  const parent = pensParentZone(zone);
  if (!parent) return '';
  const host = `${dashboardHost}.${parent}`;
  if (!isValidHostname(host)) return '';
  return `https://${host}/`;
}

export function showErrorIn(doc, id, err) {
  const p = doc && typeof doc.getElementById === 'function' ? doc.getElementById(id) : null;
  if (!p) return;
  p.textContent = err && err.message ? err.message : String(err);
  p.hidden = false;
}
