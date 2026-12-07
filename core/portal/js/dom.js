// Shared DOM, formatting, clipboard, QR, and two-press confirmation helpers.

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

export function formatTimestamp(unixSec) {
  return new Date(unixSec * 1000).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    timeZoneName: 'short',
  });
}

export function formatDuration(seconds) {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s <= 0) return '';
  if (s % 86400 === 0) {
    const d = s / 86400;
    return d === 1 ? '1 day' : `${d} days`;
  }
  if (s % 3600 === 0) {
    const h = s / 3600;
    return h === 1 ? '1 hour' : `${h} hours`;
  }
  if (s >= 86400) {
    const d = Math.round(s / 86400);
    return d === 1 ? '1 day' : `${d} days`;
  }
  if (s >= 3600) {
    const h = Math.round(s / 3600);
    return h === 1 ? '1 hour' : `${h} hours`;
  }
  const m = Math.max(1, Math.round(s / 60));
  return m === 1 ? '1 minute' : `${m} minutes`;
}

export function formatTimeLeft(expiresAtUnix, nowMs = Date.now()) {
  const left = Number(expiresAtUnix) - nowMs / 1000;
  if (!Number.isFinite(left) || left <= 0) return '';
  if (left >= 48 * 3600) {
    return `${Math.ceil(left / 86400)} days`;
  }
  if (left >= 90 * 60) {
    const h = Math.ceil(left / 3600);
    return h === 1 ? '1 hour' : `${h} hours`;
  }
  if (left >= 60) {
    return `${Math.ceil(left / 60)} min`;
  }
  return 'under 1 min';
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

export function setQR(img, svg, show) {
  if (show && svg) {
    img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    img.hidden = false;
  } else {
    if (typeof img.removeAttribute === 'function') img.removeAttribute('src');
    else img.src = '';
    img.hidden = true;
  }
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

export function isValidHostname(raw) {
  const s = String(raw || '').trim().toLowerCase();
  return s.length > 0 && s.length <= 253 && SAFE_BARE_HOSTNAME_RE.test(s);
}

export function isValidHttpsURL(raw) {
  if (typeof raw !== 'string' || !raw) return false;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && Boolean(u.hostname) && !u.username && !u.password;
  } catch (_) {
    return false;
  }
}

export function showErrorIn(doc, id, err) {
  const p = doc && typeof doc.getElementById === 'function' ? doc.getElementById(id) : null;
  if (!p) return;
  p.textContent = err && err.message ? err.message : String(err);
  p.hidden = false;
}

// Two presses instead of a browser dialog, scoped to the exact connected button
// element so a list re-render never causes a brand-new button to fire on 1st click.
export function createPressTwice({
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = id => clearTimeout(id),
  timeoutMs = 5000,
} = {}) {
  const armed = new Map();

  function pressTwice(key, btn, warn) {
    const existing = armed.get(key);
    if (existing) {
      clearTimer(existing.tid);
      armed.delete(key);
      if (existing.btn === btn && btn.isConnected) {
        btn.textContent = existing.was;
        btn.classList.remove('armed');
        return true;
      }
      if (existing.btn && existing.btn.isConnected) {
        existing.btn.textContent = existing.was;
        existing.btn.classList.remove('armed');
      }
    }
    const was = btn.textContent;
    btn.textContent = warn;
    btn.classList.add('armed');
    const tid = setTimer(() => {
      armed.delete(key);
      if (btn.isConnected) {
        btn.textContent = was;
        btn.classList.remove('armed');
      }
    }, timeoutMs);
    armed.set(key, { tid, btn, was });
    return false;
  }

  pressTwice.clearAll = () => {
    for (const entry of armed.values()) {
      clearTimer(entry.tid);
      if (entry.btn && entry.btn.isConnected) {
        entry.btn.textContent = entry.was;
        entry.btn.classList.remove('armed');
      }
    }
    armed.clear();
  };

  return pressTwice;
}
