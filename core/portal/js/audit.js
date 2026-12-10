import { el, formatTimestamp, showErrorIn } from './dom.js';

const AUDIT_ACTION_LABELS = Object.assign(Object.create(null), {
  'member.add': 'member added',
  'member.role': 'role changed',
  'member.suspend': 'suspended',
  'member.resume': 'resumed',
  'member.kick': 'removed',
  'invite.mint': 'invite created',
  'invite.revoke': 'invite revoked',
  'invite.redeem': 'invite redeemed',
  'pen_code.open': 'pen code opened',
  'pen_code.rotate': 'pen code rotated',
  'pen_code.extend': 'pen code extended',
  'pen_code.close': 'pen code closed',
  'pen_code.auto_close': 'pen code auto-closed',
  'pen_code.redeem': 'pen code redeemed',
  'pen_code.revoke_members': 'pen code members removed',
  'pen_code.brute_force_alert': 'failed pen-code burst',
  'device.key': 'device link created',
  'device.key_revoke': 'device link cancelled',
  'device_code.redeem': 'device link redeemed',
  'device.join': 'device joined',
  'device.remove': 'device removed',
  'device.gone': 'device left',
  'device.reject': 'device rejected',
  'name.claim': 'site added',
  'name.note': 'site note updated',
  'name.release': 'site removed',
  'acme.eab': 'cert fallback issued',
  'pen.delete.token': 'delete link created',
  'code_hmac.reconcile': 'codes expired after key rotation',
});

const WORK_AUDIT_ACTION_LABELS = Object.assign(Object.create(null), {
  'pen_code.open': 'join code opened',
  'pen_code.rotate': 'join code rotated',
  'pen_code.extend': 'join code extended',
  'pen_code.close': 'join code closed',
  'pen_code.auto_close': 'join code auto-closed',
  'pen_code.redeem': 'join code redeemed',
  'pen_code.revoke_members': 'join code members removed',
  'pen_code.brute_force_alert': 'failed join-code burst',
});

export function formatAuditDetail(detail) {
  return String(detail || '').replace(/\b(expires_at|closed_at|paid_until|grace_until)=(\d{9,12})\b/g, (match, key, secs) => {
    const formatted = formatTimestamp(Number(secs));
    if (!formatted) return match;
    const label = key === 'expires_at' ? 'expires' : key.replace(/_/g, ' ');
    return `${label} ${formatted}`;
  });
}

export function createAuditSection({ doc, api, getIsWork = () => false }) {
  const $ = id => doc.getElementById(id);
  let cached = [];
  let shown = 25;

  function render() {
    const ul = $('audit-list');
    ul.replaceChildren();
    const slice = cached.slice(0, shown);
    const isWork = getIsWork();
    $('audit-count').textContent = cached.length
      ? `${slice.length}${slice.length < cached.length ? ' of ' + cached.length : ''} event${cached.length === 1 ? '' : 's'}`
      : '';
    $('audit-empty').hidden = cached.length > 0;
    $('audit-more').hidden = slice.length >= cached.length;

    for (const a of slice) {
      const li = el(doc, 'li', 'audit-row');
      const main = el(doc, 'div', 'audit-main');
      const head = el(doc, 'div', 'audit-head');
      const rawAct = a.action || 'event';
      const label = (isWork && WORK_AUDIT_ACTION_LABELS[rawAct]) || AUDIT_ACTION_LABELS[rawAct] || rawAct;
      const isWarn = rawAct.includes('kick') || rawAct.includes('suspend') || rawAct.includes('revoke') || rawAct.includes('reject') || rawAct.includes('delete') || rawAct.includes('auto_close') || rawAct.includes('brute_force');
      head.append(el(doc, 'span', isWarn ? 'tag warn' : 'tag', label));
      const summary = a.target ? `${a.actor || 'system'} → ${a.target}` : (a.actor || 'system');
      head.append(el(doc, 'span', 'audit-summary', summary));
      main.append(head);
      if (a.detail) {
        main.append(el(doc, 'div', 'muted small audit-detail', formatAuditDetail(a.detail)));
      }
      const ts = el(doc, 'span', 'muted small audit-time', a.at ? formatTimestamp(a.at) : '');
      li.append(main, ts);
      ul.append(li);
    }
  }

  async function load() {
    $('audit-err').hidden = true;
    const log = await api('GET', '/admin/audit?limit=250');
    cached = Array.isArray(log) ? log : [];
    render();
  }

  $('audit-more').onclick = () => {
    shown += 25;
    render();
  };
  $('audit-refresh').onclick = () => load().catch(e => showErrorIn(doc, 'audit-err', e));

  return { load, render };
}
