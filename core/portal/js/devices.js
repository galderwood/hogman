import {
  copyToClipboard,
  el,
  formatDuration,
  formatTimeLeft,
  formatTimestamp,
  presenceBadge,
  setQR,
  showErrorIn,
} from './dom.js';

export function renderPendingDeviceKeys({
  doc,
  api,
  pressTwice,
  wrapId = 'pending-keys-wrap',
  listId = 'pending-keys',
  errId = 'pending-keys-err',
  keyPrefix = 'pendkey',
  showMember = false,
  onAfterCancel,
}, keys) {
  const $ = id => doc.getElementById(id);
  const wrap = $(wrapId);
  const ul = $(listId);
  if (!wrap || !ul) return;
  const list = Array.isArray(keys) ? keys : [];
  ul.replaceChildren();
  wrap.hidden = list.length === 0;
  if ($(errId)) $(errId).hidden = true;

  for (const k of list) {
    const li = el(doc, 'li', 'pending-key-row');
    const main = el(doc, 'div', 'pending-key-main');
    const head = el(doc, 'div', 'pending-key-head');
    head.append(el(doc, 'span', 'tag', k.kind || 'personal'));
    if (showMember && k.member) {
      head.append(el(doc, 'span', 'member-name', k.member));
    }
    const expText = k.expires_at ? `Waiting to be used \u2014 expires ${formatTimestamp(k.expires_at)}` : 'Waiting to be used';
    head.append(el(doc, 'span', 'grow', expText));
    main.append(head);

    const metaParts = [`#${k.id}`];
    if (k.created_at) metaParts.push(`created ${formatTimestamp(k.created_at)}`);
    main.append(el(doc, 'div', 'muted small pending-key-meta', metaParts.join(' \u00b7 ')));

    const cancelBtn = el(doc, 'button', 'link danger', 'Cancel');
    cancelBtn.type = 'button';
    cancelBtn.onclick = async () => {
      if (!pressTwice(keyPrefix + k.id, cancelBtn, 'Press again to cancel')) return;
      cancelBtn.disabled = true;
      if ($(errId)) $(errId).hidden = true;
      try {
        await api('DELETE', '/device-keys/' + k.id);
      } catch (e) {
        if (!e || e.status !== 404) {
          cancelBtn.disabled = false;
          if ($(errId)) showErrorIn(doc, errId, e);
          return;
        }
      }
      if (onAfterCancel) await onAfterCancel(k.id);
    };
    li.append(main, cancelBtn);
    ul.append(li);
  }
}

export function createDeviceLinkAdder({
  doc,
  api,
  clipboard,
  setIntervalFn = (fn, ms) => setInterval(fn, ms),
  clearIntervalFn = id => clearInterval(id),
  now = () => Date.now(),
  onKeyCreated,
}) {
  const $ = id => doc.getElementById(id);
  let timer = null;
  let activeKeyId = null;
  let activeKeyMintedAt = null;
  let minting = false;

  function clearActiveLink() {
    activeKeyId = null;
    activeKeyMintedAt = null;
    clearIntervalFn(timer);
    timer = null;
    if ($('newlink')) $('newlink').hidden = true;
    if ($('add-device-card')) $('add-device-card').hidden = true;
    if ($('linktext')) $('linktext').textContent = '';
    if ($('qr')) setQR($('qr'), '', false);
  }

  async function addPersonal() {
    if ($('add-device-card')) $('add-device-card').hidden = false;
    if ($('adderr')) $('adderr').hidden = true;
    if ($('add-personal')) $('add-personal').disabled = true;
    minting = true;
    try {
      const r = await api('POST', '/devices', { kind: 'personal' });
      activeKeyId = r.id ?? null;
      activeKeyMintedAt = now();
      if ($('qr')) setQR($('qr'), r.join_qr_svg, true);
      if ($('computer-line')) {
        $('computer-line').textContent = 'Open this link on your other computer and follow the steps:';
      }
      if ($('linktext')) $('linktext').textContent = r.join_link;
      if ($('newlink')) $('newlink').hidden = false;
      clearIntervalFn(timer);
      const tick = () => {
        const leftText = formatTimeLeft(r.expires_at, now());
        if (!leftText) {
          if ($('expires')) $('expires').textContent = 'Expired. Make a new one.';
          if ($('linktext')) $('linktext').textContent = '';
          if ($('copy')) $('copy').disabled = true;
          if ($('qr')) $('qr').classList.add('expired');
          clearIntervalFn(timer);
          timer = null;
          return;
        }
        if ($('expires')) {
          $('expires').textContent = `Works once \u00b7 expires in ${leftText} (${formatTimestamp(r.expires_at)}).`;
        }
      };
      if ($('copy')) {
        $('copy').disabled = false;
        $('copy').onclick = () => {
          if (!formatTimeLeft(r.expires_at, now())) {
            tick();
            return;
          }
          return copyToClipboard(r.join_link, $('copy'), clipboard);
        };
        $('copy').textContent = 'Copy link';
      }
      if ($('qr')) $('qr').classList.remove('expired');
      tick();
      timer = setIntervalFn(tick, 15000);
      if (onKeyCreated) {
        await Promise.resolve(onKeyCreated(r)).catch(() => {});
      }
    } catch (e) {
      showErrorIn(doc, 'adderr', e);
    } finally {
      minting = false;
      if ($('add-personal')) $('add-personal').disabled = false;
    }
  }

  if ($('add-personal')) $('add-personal').onclick = () => addPersonal();
  if ($('add-device-close')) {
    $('add-device-close').onclick = () => clearActiveLink();
  }
  return {
    add: addPersonal,
    destroy: clearActiveLink,
    notifyKeyCancelled(id) {
      if (activeKeyId != null && activeKeyId === id) {
        clearActiveLink();
      }
    },
    syncPendingKeys(pendingKeys, { fetchedAt = null } = {}) {
      if (minting || activeKeyId == null || !Array.isArray(pendingKeys)) return;
      if (fetchedAt != null && activeKeyMintedAt != null && fetchedAt < activeKeyMintedAt) {
        return;
      }
      const stillOpen = pendingKeys.some(k => k && k.id === activeKeyId);
      if (!stillOpen) {
        clearActiveLink();
      }
    },
  };
}

export function createDevicesSection({
  doc,
  api,
  pressTwice,
  getMe,
  getIsWork = () => false,
  onAfterDelete,
  onAfterCancelKey,
  onLoaded,
  onConnectMachine = null,
}) {
  const $ = id => doc.getElementById(id);
  let adminDevices = [];
  let adminLoaded = false;
  let adminPendingKeys = [];
  const filter = { q: '', scope: 'all' };

  function updateCardHint(me, isWork) {
    const hint = $('device-card-hint');
    if (hint && me) {
      const ttl = formatDuration(me.device_key_ttl_seconds);
      const validClause = ttl ? ` (valid ${ttl})` : '';
      hint.textContent = isWork
        ? `Browse and manage this pen from another staff workstation or laptop. Works once${validClause} \u2014 cancel it here any time before it's used.`
        : `Browse this pen from your phone, tablet, or another laptop. Works once${validClause} \u2014 cancel it here any time before it's used.`;
    }
    const personalDesc = $('connect-personal-desc');
    if (personalDesc) {
      personalDesc.textContent = isWork
        ? 'Browse this pen from another staff workstation, laptop, or mobile device.'
        : 'Browse this pen from your phone, tablet, or another laptop.';
    }
    const machineDesc = $('connect-machine-desc');
    if (machineDesc) {
      machineDesc.textContent = isWork
        ? 'Host internal web apps or LAN bridges from an on-site server or always-on computer \u2014 run one initial terminal/SSH command, then manage everything on that box from your browser.'
        : 'Host apps or folders from a home server or always-on computer \u2014 run one initial terminal/SSH command, then manage and share everything on that box from your browser.';
    }
  }

  function render() {
    const me = getMe();
    if (!me || !me.devices) {
      if ($('connect-actions')) $('connect-actions').hidden = true;
      return;
    }
    const isWork = getIsWork();
    const isAdmin = Boolean(me.is_admin);
    const myHandle = me.member && me.member.handle ? me.member.handle : '';
    const myIds = new Set((me.devices || []).map(d => d.id));

    updateCardHint(me, isWork);
    if ($('connect-actions')) $('connect-actions').hidden = false;
    if ($('devices-filter-bar')) $('devices-filter-bar').hidden = !isAdmin;
    if ($('devices-refresh')) $('devices-refresh').hidden = !isAdmin;
    if ($('devices-intro')) {
      if (isAdmin) {
        $('devices-intro').textContent = isWork
          ? 'Every enrolled staff workstation and bridge server across this pen. Remove a lost laptop or retired bridge at any time.'
          : 'Every enrolled computer and server across this pen. Filter to Mine or remove a lost computer at any time.';
      } else {
        $('devices-intro').textContent = isWork
          ? 'Your enrolled workstations on this pen. Remove a lost computer at any time.'
          : 'Your enrolled computers on this pen. Remove a lost computer at any time.';
      }
    }

    const source = isAdmin && adminLoaded
      ? adminDevices
      : (me.devices || []).map(d => ({ ...d, member: d.member || myHandle }));
    const { q, scope } = filter;
    const filtered = isAdmin
      ? source.filter(d => {
          if (scope === 'mine') {
            if (d.member ? d.member !== myHandle : !myIds.has(d.id)) return false;
          } else if (scope === 'personal' && d.kind !== 'personal') {
            return false;
          } else if (scope === 'server' && d.kind !== 'server') {
            return false;
          }
          if (!q) return true;
          const hay = `${d.name || ''} ${d.member || ''} ${d.ipv4 || ''} ${d.kind || ''}`.toLowerCase();
          return hay.includes(q);
        })
      : source;

    const countEl = $('devices-count');
    if (countEl) {
      const hasPresence = source.some(d => typeof d.online === 'boolean');
      if (isAdmin && hasPresence) {
        const onlineCount = source.filter(d => d.online === true).length;
        countEl.textContent = `${onlineCount} online \u00b7 ${filtered.length}/${source.length} shown`;
      } else {
        countEl.textContent = `${filtered.length}${filtered.length === source.length ? '' : '/' + source.length} device${filtered.length === 1 ? '' : 's'}`;
      }
    }
    if ($('devices-empty')) $('devices-empty').hidden = filtered.length > 0;

    const ul = $('devices');
    if (ul) {
      ul.replaceChildren();
      for (const d of filtered) {
        const li = el(doc, 'li', 'device-row');
        const main = el(doc, 'div', 'device-main');
        const titleRow = el(doc, 'div', 'device-title');
        titleRow.append(el(doc, 'span', 'member-name', d.name || `device #${d.id}`));
        titleRow.append(el(doc, 'span', 'tag', d.kind || 'personal'));
        const badge = presenceBadge(doc, d.online, d.last_seen);
        if (badge) titleRow.append(badge);
        main.append(titleRow);

        const metaParts = [];
        if (isAdmin && scope !== 'mine' && d.member) metaParts.push(d.member);
        if (d.ipv4) metaParts.push(d.ipv4);
        if (d.created_at) metaParts.push(`added ${formatTimestamp(d.created_at)}`);
        if (metaParts.length > 0) {
          main.append(el(doc, 'div', 'muted small device-meta', metaParts.join(' \u00b7 ')));
        }

        const right = el(doc, 'div', 'device-right');
        if (me.this_device && d.id === me.this_device.id) {
          right.append(el(doc, 'span', 'here', 'this device'));
        } else {
          const rm = el(doc, 'button', 'link danger', 'Remove');
          rm.type = 'button';
          rm.onclick = async () => {
            if (!pressTwice('dev' + d.id, rm, `Remove ${d.name}?`)) return;
            rm.disabled = true;
            if ($('devices-err')) $('devices-err').hidden = true;
            try {
              await api('DELETE', '/devices/' + d.id);
            } catch (e) {
              rm.disabled = false;
              showErrorIn(doc, 'devices-err', e);
              return;
            }
            if (onAfterDelete) await onAfterDelete();
          };
          right.append(rm);
        }
        li.append(main, right);
        ul.append(li);
      }
    }

    // Single unified Pending setup links list (never duplicated across two panels).
    const showAllMembers = isAdmin && scope !== 'mine';
    const pendingList = isAdmin && adminLoaded
      ? (scope === 'mine'
          ? adminPendingKeys.filter(k => k.member === myHandle)
          : adminPendingKeys)
      : (me.pending_device_keys || []);
    if ($('pending-keys-title')) {
      $('pending-keys-title').textContent = showAllMembers
        ? 'Pending setup links across this pen'
        : 'Pending setup links';
    }
    renderPendingDeviceKeys({
      doc,
      api,
      pressTwice,
      wrapId: 'pending-keys-wrap',
      listId: 'pending-keys',
      errId: 'pending-keys-err',
      keyPrefix: 'pendkey',
      showMember: showAllMembers,
      onAfterCancel: onAfterCancelKey || onAfterDelete,
    }, pendingList);
  }

  async function loadPendingKeys() {
    const me = getMe();
    if (!me || !me.is_admin) {
      render();
      return;
    }
    const keys = await api('GET', '/admin/device-keys');
    adminPendingKeys = Array.isArray(keys) ? keys : [];
    render();
  }

  async function load() {
    const me = getMe();
    if (!me || !me.is_admin) {
      render();
      return;
    }
    if ($('devices-err')) $('devices-err').hidden = true;
    const [dsRes, keysRes] = await Promise.allSettled([
      api('GET', '/admin/devices'),
      api('GET', '/admin/device-keys'),
    ]);
    if (dsRes.status === 'rejected') {
      throw dsRes.reason;
    }
    adminDevices = Array.isArray(dsRes.value) ? dsRes.value : [];
    if (keysRes.status === 'fulfilled') {
      adminPendingKeys = Array.isArray(keysRes.value) ? keysRes.value : [];
    }
    adminLoaded = true;
    render();
    if (onLoaded) onLoaded(adminDevices);
  }

  if ($('devices-q')) {
    $('devices-q').oninput = () => {
      const raw = $('devices-q').value.trim().toLowerCase();
      if ([...raw].length > 64) {
        showErrorIn(doc, 'devices-err', new Error('Filter query is too long (max 64 characters).'));
        return;
      }
      if ($('devices-err')) $('devices-err').hidden = true;
      filter.q = raw;
      render();
    };
  }
  if ($('devices-filter')) {
    $('devices-filter').addEventListener('click', ev => {
      const btn = ev.target && ev.target.closest ? ev.target.closest('button[data-scope]') : null;
      if (!btn) return;
      filter.scope = btn.dataset.scope;
      $('devices-filter').querySelectorAll('button[data-scope]').forEach(b => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-pressed', String(active));
      });
      render();
    });
  }
  if ($('devices-refresh')) {
    $('devices-refresh').onclick = () => load().catch(e => showErrorIn(doc, 'devices-err', e));
  }
  if ($('connect-machine') && onConnectMachine) {
    $('connect-machine').onclick = () => onConnectMachine();
  }

  return {
    load,
    loadPendingKeys,
    render,
    setScope(scope) {
      filter.scope = scope;
      if ($('devices-filter') && $('devices-filter').querySelectorAll) {
        $('devices-filter').querySelectorAll('button[data-scope]').forEach(b => {
          const active = b.dataset.scope === scope;
          b.classList.toggle('active', active);
          b.setAttribute('aria-pressed', String(active));
        });
      }
      render();
    },
    getCached: () => adminDevices,
    getPendingKeys: () => adminPendingKeys,
  };
}
