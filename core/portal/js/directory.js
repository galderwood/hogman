import { copyToClipboard, el, formatTimestamp, isValidHostname, presenceBadge, showErrorIn } from './dom.js';

export function renderOverview(doc, { me, herd, cachedSites, cachedAdminDevices, penCodeView = null, isWork = false, activeView = '' }) {
  if (!me) return;
  const $ = id => doc.getElementById(id);

  const sites = Array.isArray(cachedSites) ? cachedSites : [];
  const sitesCount = $('nav-sites-count');
  if (sitesCount) {
    sitesCount.textContent = String(sites.length);
    sitesCount.hidden = false;
  }

  const devsCount = $('nav-devices-count');
  if (devsCount) {
    const list = me.is_admin && Array.isArray(cachedAdminDevices) && cachedAdminDevices.length > 0
      ? cachedAdminDevices
      : (Array.isArray(me.devices) ? me.devices : []);
    devsCount.textContent = String(list.length);
    devsCount.hidden = !me.devices;
  }

  const membersCount = $('nav-members-count');
  if (membersCount) {
    const totalMembers = herd && (herd.q ? herd.unfilteredTotal : herd.total);
    if (me.is_admin && typeof totalMembers === 'number') {
      membersCount.textContent = String(totalMembers);
      membersCount.hidden = false;
    } else {
      membersCount.hidden = true;
    }
  }

  const pcOpen = Boolean(me.is_admin && penCodeView && penCodeView.open);
  const inviteLive = $('nav-invite-live');
  if (inviteLive) inviteLive.hidden = !pcOpen;

  const pcBanner = $('overview-pen-code-badge');
  if (pcBanner) {
    if (pcOpen && activeView !== 'members') {
      const label = isWork ? 'Team join code is active' : 'Group pen code is active';
      pcBanner.textContent =
        `${label} \u00b7 ${penCodeView.use_count || 0} of ${penCodeView.max_uses || 0} used \u00b7 Expires ${formatTimestamp(penCodeView.expires_at)} \u00b7 Manage \u2192`;
      pcBanner.hidden = false;
    } else {
      pcBanner.textContent = '';
      pcBanner.hidden = true;
    }
  }

  const settingsRenew = $('nav-settings-renew');
  if (settingsRenew) {
    const billingUrgent = Boolean(me.billing && (me.billing.state === 'grace' || me.billing.state === 'renew_only'));
    settingsRenew.hidden = !billingUrgent;
  }
}

export const UNLISTED_DEFAULT_LABEL = 'Home server';
export const UNLISTED_HONESTY_COPY =
  'Hidden from other members in this directory (not secret \u2014 TLS certs appear in public CT logs; Pen Lock controls access).';

export function renderDirectory(doc, sites, optsOrNowMs = {}) {
  const opts = typeof optsOrNowMs === 'number' ? { nowMs: optsOrNowMs } : (optsOrNowMs || {});
  const {
    nowMs = Date.now(),
    api = null,
    pressTwice = null,
    clipboard = globalThis.navigator?.clipboard,
    onAfterChange = null,
  } = opts;
  const $ = id => doc.getElementById(id);
  const list = Array.isArray(sites) ? sites : [];
  if ($('sites')) $('sites').hidden = false;
  if ($('sites-err')) $('sites-err').hidden = true;
  const ul = $('directory');
  ul.replaceChildren();
  if ($('sites-empty')) $('sites-empty').hidden = list.length > 0;
  const setSitesInfo = msg => {
    const info = $('sites-info');
    if (!info) return;
    info.textContent = msg || '';
    info.hidden = !msg;
  };

  for (const s of list) {
    const li = doc.createElement('li');
    const isUnlisted = Boolean(s.unlisted);
    if (isUnlisted) li.className = 'site-unlisted';
    const main = doc.createElement('div');
    main.className = 'site-main';
    const head = el(doc, 'div', 'site-head');
    const displayLabel = s.note
      ? (s.private || isUnlisted ? s.note : '')
      : (isUnlisted ? UNLISTED_DEFAULT_LABEL : '');
    const hasFriendlyLabel = Boolean(displayLabel);
    const validHost = isValidHostname(s.name);
    const siteURL = validHost ? 'https://' + s.name.trim().toLowerCase() : '';
    const linkEl = validHost ? doc.createElement('a') : doc.createElement('span');
    if (validHost) {
      linkEl.href = siteURL;
      linkEl.rel = 'noopener noreferrer';
    }
    linkEl.className = hasFriendlyLabel ? 'site-link site-link-label' : 'site-link';
    linkEl.textContent = hasFriendlyLabel ? displayLabel : s.name;
    head.append(linkEl);
    if (isUnlisted) {
      const unlistedBadge = el(doc, 'span', 'tag site-unlisted-badge', 'Only you');
      unlistedBadge.setAttribute('title', UNLISTED_HONESTY_COPY);
      head.append(unlistedBadge);
    }
    const badge = presenceBadge(doc, s.online, s.last_seen, nowMs);
    if (badge) head.append(badge);
    main.append(head);
    if (hasFriendlyLabel) {
      const host = doc.createElement('div');
      host.className = 'muted small site-host';
      host.textContent = s.name;
      main.append(host);
    } else if (s.note) {
      const note = doc.createElement('div');
      note.className = 'muted small';
      note.textContent = s.note;
      main.append(note);
    }
    if (isUnlisted) {
      const honestyNote = el(doc, 'div', 'muted small site-unlisted-note', UNLISTED_HONESTY_COPY);
      main.append(honestyNote);
    }

    const foot = el(doc, 'div', 'site-foot');
    const by = el(doc, 'span', 'muted small site-owner', `run by ${s.member}`);
    const actions = el(doc, 'div', 'site-actions');

    if (siteURL) {
      const copyBtn = el(doc, 'button', 'link small', 'Copy URL');
      copyBtn.type = 'button';
      copyBtn.onclick = () => copyToClipboard(siteURL, copyBtn, clipboard);
      actions.append(copyBtn);
    }

    if (s.can_manage && api && s.short_name) {
      const editBtn = el(doc, 'button', 'link small', s.note ? 'Edit note' : 'Add note');
      editBtn.type = 'button';
      editBtn.onclick = () => {
        if (main.dataset && main.dataset.editing === '1') return;
        if (main.dataset) main.dataset.editing = '1';
        editBtn.hidden = true;
        const form = el(doc, 'form', 'site-note-form');
        const input = el(doc, 'input', 'site-note-input');
        input.type = 'text';
        input.value = s.note || '';
        input.placeholder = isUnlisted
          ? `Machine label (default: ${UNLISTED_DEFAULT_LABEL})`
          : (s.private ? 'Label shown in directory' : 'Short description (optional)');
        const saveBtn = el(doc, 'button', 'small primary', 'Save');
        saveBtn.type = 'submit';
        const cancelBtn = el(doc, 'button', 'link small', 'Cancel');
        cancelBtn.type = 'button';
        const closeEditor = () => {
          if (main.dataset) delete main.dataset.editing;
          editBtn.hidden = false;
          if (form.remove) form.remove();
        };
        cancelBtn.onclick = closeEditor;
        form.onsubmit = async ev => {
          if (ev && ev.preventDefault) ev.preventDefault();
          saveBtn.disabled = cancelBtn.disabled = true;
          $('sites-err').hidden = true;
          setSitesInfo('');
          try {
            await api('PATCH', '/names/' + encodeURIComponent(s.short_name), { note: input.value });
          } catch (e) {
            saveBtn.disabled = cancelBtn.disabled = false;
            showErrorIn(doc, 'sites-err', e);
            return;
          }
          if (onAfterChange) await onAfterChange();
        };
        form.append(input, saveBtn, cancelBtn);
        main.append(form);
        if (input.focus) input.focus();
      };
      actions.append(editBtn);

      if (pressTwice) {
        const rmBtn = el(doc, 'button', 'link danger small', 'Remove');
        rmBtn.type = 'button';
        const label = hasFriendlyLabel ? displayLabel : s.short_name;
        const confirmLabel = s.remove_device_id
          ? `Remove ${label} and disconnect its server?`
          : `Remove ${label}?`;
        rmBtn.onclick = async () => {
          if (!pressTwice('site:' + s.name, rmBtn, confirmLabel)) return;
          rmBtn.disabled = true;
          $('sites-err').hidden = true;
          setSitesInfo('');
          try {
            if (s.remove_device_id) {
              await api('DELETE', '/devices/' + s.remove_device_id + '?only_name=' + encodeURIComponent(s.short_name));
              setSitesInfo(
                isUnlisted
                  ? `Removed ${s.name} and disconnected its server.`
                  : `Removed ${s.name} and disconnected its server (run "hogman share stop ${s.short_name}" on its host computer to clean up local files).`,
              );
            } else {
              await api('DELETE', '/names/' + encodeURIComponent(s.short_name));
              setSitesInfo(`Released ${s.name}.`);
            }
          } catch (e) {
            rmBtn.disabled = false;
            showErrorIn(doc, 'sites-err', e);
            return;
          }
          if (onAfterChange) await onAfterChange();
        };
        actions.append(rmBtn);
      }
    }

    foot.append(by, actions);
    li.append(main, foot);
    ul.append(li);
  }
}
