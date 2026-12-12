import { el, formatUTCDate, formatUTCTime, safeHttpsURL } from './dom.js';

function createRenewButton({ doc, api, navigate, errEl, cls }) {
  const btn = el(doc, 'button', cls, 'Renew now');
  btn.type = 'button';
  btn.onclick = async () => {
    btn.disabled = true;
    if (errEl) errEl.hidden = true;
    try {
      const r = await api('POST', '/billing/renew-token', {});
      const safeUrl = safeHttpsURL(r && r.url);
      if (safeUrl) {
        navigate(safeUrl);
        return;
      }
      throw new Error('Renewal link was not returned.');
    } catch (e) {
      if (errEl) {
        errEl.textContent = e.message;
        errEl.hidden = false;
      }
      btn.disabled = false;
    }
  };
  return btn;
}

export function renderBillingBanner({ doc, api, navigate, now = () => Date.now() }, me, st) {
  const banner = doc.getElementById('billing-banner');
  if (!banner) return;
  if (!st || (st.state !== 'grace' && st.state !== 'renew_only')) {
    banner.hidden = true;
    if (typeof banner.replaceChildren === 'function') banner.replaceChildren();
    return;
  }

  const p = doc.createElement('p');
  const errP = el(doc, 'p', 'error');
  errP.id = 'billing-err';
  errP.setAttribute('role', 'alert');
  errP.hidden = true;
  const strong = doc.createElement('strong');

  const appendRenewButton = () => {
    if (!st.can_renew) return;
    p.append(doc.createTextNode(' '));
    p.append(createRenewButton({ doc, api, navigate, errEl: errP, cls: 'link' }));
  };

  if (st.state === 'renew_only') {
    strong.textContent = 'Woken for renewal: ';
    p.append(strong);
    let until = 'shortly';
    if (st.wake_until) {
      const d = new Date(st.wake_until);
      if (!Number.isNaN(d.getTime())) {
        const mins = Math.max(0, Math.ceil((d.getTime() - now()) / 60000));
        until = `${formatUTCTime(d)} UTC (${mins} min left)`;
      }
    }
    p.append(doc.createTextNode(
      `this pen is temporarily awake for billing renewal until ${until}. ` +
      'Shares, invites, devices, and access for other members are unavailable until the pen is renewed. ' +
      'Once payment completes, normal access restores automatically.'
    ));
    appendRenewButton();
    banner.replaceChildren(p, errP);
    banner.hidden = false;
    return;
  }

  strong.textContent = 'Renewal needed: ';
  p.append(strong);
  let until = 'soon';
  if (st.grace_until) {
    const d = new Date(st.grace_until);
    if (!Number.isNaN(d.getTime())) {
      const days = Math.max(0, Math.ceil((d.getTime() - now()) / 86400000));
      until = `${formatUTCDate(d)} (${days} day${days === 1 ? '' : 's'} left)`;
    }
  }
  if (me && me.is_admin) {
    p.append(doc.createTextNode(
      `this pen is in its 30-day grace period and will go to sleep on ${until}. ` +
      'Any owner or admin can renew from this page for a fresh year (an admin who pays becomes an owner).'
    ));
    appendRenewButton();
  } else {
    p.append(doc.createTextNode(
      `this pen is in its 30-day grace period and will go to sleep on ${until}. ` +
      'Ask an owner or admin to renew it from this page.'
    ));
  }
  banner.replaceChildren(p, errP);
  banner.hidden = false;
}
