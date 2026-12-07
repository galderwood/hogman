import { el, formatUTCDate, formatUTCTime, isValidHttpsURL } from './dom.js';

function createRenewButton({ doc, api, navigate, errEl, cls }) {
  const btn = el(doc, 'button', cls, 'Renew now');
  btn.type = 'button';
  btn.onclick = async () => {
    btn.disabled = true;
    if (errEl) errEl.hidden = true;
    try {
      const r = await api('POST', '/billing/renew-token', {});
      if (isValidHttpsURL(r && r.url)) {
        navigate(r.url);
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

export function renderSettingsPlan({ doc, api, navigate }, me, isWork = false) {
  const $ = id => doc.getElementById(id);
  const kv = $('settings-kv');
  if (!kv || !me) return;
  kv.replaceChildren();

  const addRow = (label, value, warn = false) => {
    kv.append(el(doc, 'dt', '', label));
    kv.append(el(doc, 'dd', warn ? 'warn-text' : '', value));
  };

  addRow(isWork ? 'Network' : 'Pen', me.zone || '—');
  if (me.member) {
    const role = me.member.role || (me.is_owner ? 'owner' : (me.is_admin ? 'admin' : 'member'));
    addRow('Signed in as', `${me.member.handle} (${role})`);
  }
  if (me.this_device && me.this_device.name) {
    addRow('This device', me.this_device.name);
  }
  if (me.is_admin && typeof me.owners === 'number' && me.owners > 0) {
    const ownerText = me.owners === 1
      ? (me.is_owner ? '1 owner — appoint a backup owner under Members' : '1 owner — no backup owner')
      : `${me.owners} owners`;
    addRow('Owners', ownerText, me.owners === 1);
  }

  const b = me.billing;
  const planLabel = b && b.plan
    ? (b.plan === 'work' ? 'Work' : (b.plan === 'personal' ? 'Personal' : (b.plan === 'free' ? 'Free' : String(b.plan))))
    : '';
  let statusText = planLabel || 'Active';
  let statusWarn = false;
  if (b && b.state === 'grace') {
    const graceDate = formatUTCDate(b.grace_until);
    statusText = `${planLabel ? planLabel + ' · ' : ''}Grace period${graceDate ? ' (sleeps ' + graceDate + ')' : ''}`;
    statusWarn = true;
  } else if (b && b.state === 'renew_only') {
    statusText = 'Temporary wake for renewal';
    statusWarn = true;
  } else if (b && b.state === 'active') {
    const paidDate = formatUTCDate(b.paid_until);
    statusText = paidDate ? `${planLabel || 'Active'} · Paid until ${paidDate}` : (planLabel || 'Active');
  }
  addRow('Plan & status', statusText, statusWarn);

  const renewRow = $('settings-renew-row');
  const errEl = $('settings-plan-err');
  if (errEl) errEl.hidden = true;
  if (renewRow) {
    renewRow.replaceChildren();
    if (b && b.can_renew && (b.state === 'grace' || b.state === 'renew_only')) {
      renewRow.append(createRenewButton({ doc, api, navigate, errEl, cls: 'primary' }));
      renewRow.hidden = false;
    } else {
      renewRow.hidden = true;
    }
  }
}

export function renderPenDelete({ doc, api, navigate }, me) {
  const $ = id => doc.getElementById(id);
  const sec = $('pen-delete');
  if (!sec) return;
  const pd = me && me.pen_delete;
  if (!me || !me.is_owner || !pd || !pd.can_delete || !pd.pen) {
    sec.hidden = true;
    return;
  }

  const pen = String(pd.pen);
  $('pen-delete-name').textContent = pen;
  $('pen-delete-lead-name').textContent = pen;
  $('pen-delete-label').textContent = `Type ${pen} to confirm`;
  $('pen-delete-input').placeholder = pen;

  const ul = $('pen-delete-bullets');
  ul.replaceChildren();
  const addBullet = text => {
    const li = doc.createElement('li');
    li.textContent = text;
    ul.append(li);
  };
  const mCount = typeof pd.member_count === 'number' ? pd.member_count : 0;
  const dCount = typeof pd.device_count === 'number' ? pd.device_count : 0;
  addBullet(`Everyone in this pen (${mCount} member${mCount === 1 ? '' : 's'}, ${dCount} device${dCount === 1 ? '' : 's'}) loses access right away.`);
  if (Array.isArray(pd.other_owners) && pd.other_owners.length > 0) {
    const n = pd.other_owners.length;
    addBullet(`This also removes it for ${n} other owner${n === 1 ? '' : 's'} (${pd.other_owners.join(', ')}).`);
  }
  addBullet('Any active yearly subscription is cancelled immediately (remaining paid time is forfeited — no refund).');
  addBullet(`The name ${pen} is permanently retired and cannot be reused.`);
  addBullet('Encrypted backups are kept for 30 days and then deleted.');

  const openRow = $('pen-delete-open-row');
  const box = $('pen-delete-confirm-box');
  const inp = $('pen-delete-input');
  const go = $('pen-delete-go');
  const err = $('pen-delete-err');
  const syncMatch = () => {
    const val = inp.value.trim();
    go.disabled = [...val].length > 63 || val.toLowerCase() !== pen.toLowerCase();
  };
  inp.oninput = () => {
    const val = inp.value.trim();
    if ([...val].length > 63) {
      err.textContent = `Pen name confirmation is too long (max 63 characters). Type ${pen} to confirm.`;
      err.hidden = false;
    } else {
      err.hidden = true;
    }
    syncMatch();
  };
  $('pen-delete-open').onclick = () => {
    openRow.hidden = true;
    box.hidden = false;
    err.hidden = true;
    inp.value = '';
    syncMatch();
    if (typeof inp.focus === 'function') inp.focus();
  };
  $('pen-delete-cancel').onclick = () => {
    box.hidden = true;
    openRow.hidden = false;
    err.hidden = true;
    inp.value = '';
    syncMatch();
  };
  $('pen-delete-form').onsubmit = async ev => {
    ev.preventDefault();
    err.hidden = true;
    const val = inp.value.trim();
    if (val.toLowerCase() !== pen.toLowerCase()) {
      err.textContent = `Type ${pen} to confirm.`;
      err.hidden = false;
      return;
    }
    go.disabled = true;
    try {
      const r = await api('POST', '/pen/delete-token', { confirm: val });
      if (isValidHttpsURL(r && r.url)) {
        navigate(r.url);
        return;
      }
      throw new Error('Delete confirmation link was not returned.');
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
      syncMatch();
    }
  };
  sec.hidden = false;
}
