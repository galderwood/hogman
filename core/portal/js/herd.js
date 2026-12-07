import { el, showErrorIn } from './dom.js';

export function createHerdSection({
  doc,
  api,
  pressTwice,
  getMe,
  getIsWork,
  onAfterKick,
  onAuditChanged,
  onOverviewChanged,
  onPenCodeChanged = null,
  onOwnersChanged = null,
  setTimerFn = (fn, ms) => setTimeout(fn, ms),
  clearTimerFn = id => clearTimeout(id),
}) {
  const $ = id => doc.getElementById(id);
  const herd = { q: '', offset: 0, total: 0, unfilteredTotal: null, seq: 0 };

  function updateCount() {
    const shown = $('members').children.length;
    const isWork = getIsWork();
    $('herd-count').textContent = herd.q
      ? `${herd.total} match${herd.total === 1 ? '' : 'es'} for “${herd.q}”`
      : `${herd.total} ${isWork ? (herd.total === 1 ? 'member' : 'members') : 'in the pen'}${shown < herd.total ? `, showing ${shown}` : ''}`;
    $('herd-more').hidden = shown >= herd.total;
  }

  function updateSoloOwner() {
    const me = getMe();
    $('solo-owner').hidden = !(me.is_owner && me.owners === 1);
  }

  function closeOtherDrawers(except) {
    for (const row of $('members').children) {
      if (row === except) continue;
      const d = row.querySelector('.member-drawer');
      const b = row.querySelector('.manage-btn');
      if (d && !d.hidden) {
        d.hidden = true;
        if (b) {
          b.setAttribute('aria-expanded', 'false');
          b.textContent = 'Manage';
        }
      }
    }
  }

  function memberRow(m) {
    const me = getMe();
    const isWork = getIsWork();
    const li = el(doc, 'li', 'member-row');
    const main = el(doc, 'div', 'member-main');
    const idCol = el(doc, 'div', 'member-id');
    idCol.append(el(doc, 'span', 'member-name', m.handle));
    if (m.role !== 'member') idCol.append(el(doc, 'span', 'tag', m.role));
    if (m.status === 'suspended') idCol.append(el(doc, 'span', 'tag warn', 'suspended'));
    if (m.pen_code_id != null) {
      idCol.append(el(doc, 'span', 'tag', isWork ? 'joined via join code' : 'joined via pen code'));
    }

    const rightCol = el(doc, 'div', 'member-right');
    rightCol.append(el(doc, 'span', 'muted small member-devices', `${m.devices} device${m.devices === 1 ? '' : 's'}`));
    main.append(idCol, rightCol);
    li.append(main);

    if (m.id === me.member.id) {
      rightCol.append(el(doc, 'span', 'here', 'you'));
      return li;
    }
    // An admin can't act on an owner or another admin; the API refuses if tried.
    if (!me.is_owner && m.role !== 'member') return li;

    const drawer = el(doc, 'div', 'member-drawer');
    drawer.hidden = true;

    const makeBtn = (label, danger, action, body, confirmText, after) => {
      const b = el(doc, 'button', danger ? 'link danger' : 'link', label);
      b.type = 'button';
      b.onclick = async () => {
        if (confirmText && !pressTwice(action + m.id, b, confirmText)) return;
        b.disabled = true;
        $('herd-err').hidden = true;
        try {
          await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/${action}`, body || {});
          after();
        } catch (e) {
          b.disabled = false;
          showErrorIn(doc, 'herd-err', e);
        }
      };
      return b;
    };
    const redraw = () => {
      const hadFocus = Boolean(
        doc.activeElement && typeof li.contains === 'function' && li.contains(doc.activeElement),
      );
      const next = memberRow(m);
      li.replaceWith(next);
      if (hadFocus && typeof next.querySelector === 'function') {
        const manageBtn = next.querySelector('.manage-btn');
        if (manageBtn && typeof manageBtn.focus === 'function') {
          manageBtn.focus();
        }
      }
    };

    const accessGroup = el(doc, 'div', 'drawer-group');
    accessGroup.append(el(doc, 'span', 'drawer-label', 'Access'));
    if (m.status === 'suspended') {
      accessGroup.append(makeBtn('Resume', false, 'resume', null, null, () => {
        m.status = 'active';
        redraw();
        onAuditChanged();
        if (onPenCodeChanged) onPenCodeChanged();
      }));
    } else {
      accessGroup.append(makeBtn('Suspend', false, 'suspend',
        { reason: isWork ? 'suspended from the portal' : 'suspended from the home page' },
        `Suspend ${m.handle}?`, () => {
          m.status = 'suspended';
          redraw();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
        }));
    }
    accessGroup.append(makeBtn(isWork ? 'Remove' : 'Kick', true, 'kick',
      { reason: isWork ? 'removed from the portal' : 'kicked from the home page' },
      isWork ? `Remove ${m.handle} permanently?` : `Kick ${m.handle} for good?`,
      () => {
        li.remove();
        herd.total = Math.max(0, herd.total - 1);
        herd.offset = Math.max(0, herd.offset - 1);
        if (herd.unfilteredTotal !== null) {
          herd.unfilteredTotal = Math.max(0, herd.unfilteredTotal - 1);
        }
        updateCount();
        onOverviewChanged();
        onAfterKick();
      }));
    drawer.append(accessGroup);

    const roleBtns = [];
    if (me.is_owner && m.role !== 'owner') {
      const to = m.role === 'admin' ? 'member' : 'admin';
      roleBtns.push(makeBtn(`Make ${to}`, false, 'role', { role: to }, null, () => {
        m.role = to;
        redraw();
        onAuditChanged();
        if (onPenCodeChanged) onPenCodeChanged();
      }));
    }
    // A second owner keeps the pen recoverable if one device is lost. Owners are
    // fully trusted: they can do everything, including demoting other owners.
    if (me.is_owner && m.role === 'admin') {
      roleBtns.push(makeBtn('Make owner', false, 'role', { role: 'owner' },
        `Make ${m.handle} an owner? Owners can do everything you can, including demoting you.`,
        () => {
          m.role = 'owner';
          me.owners++;
          redraw();
          updateSoloOwner();
          onOverviewChanged();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
          if (onOwnersChanged) onOwnersChanged();
        }));
    }
    if (me.is_owner && m.role === 'owner') {
      roleBtns.push(makeBtn('Make admin', false, 'role', { role: 'admin' },
        `Make ${m.handle} an admin instead of an owner?`,
        () => {
          m.role = 'admin';
          me.owners--;
          redraw();
          updateSoloOwner();
          onOverviewChanged();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
          if (onOwnersChanged) onOwnersChanged();
        }));
    }
    if (roleBtns.length) {
      const roleGroup = el(doc, 'div', 'drawer-group');
      roleGroup.append(el(doc, 'span', 'drawer-label', 'Role'), ...roleBtns);
      drawer.append(roleGroup);
    }

    const toggle = el(doc, 'button', 'link manage-btn', 'Manage');
    toggle.type = 'button';
    toggle.setAttribute('aria-expanded', 'false');
    toggle.onclick = () => {
      const opening = drawer.hidden;
      if (opening) closeOtherDrawers(li);
      drawer.hidden = !opening;
      toggle.setAttribute('aria-expanded', String(opening));
      toggle.textContent = opening ? 'Close' : 'Manage';
    };
    rightCol.append(toggle);
    li.append(drawer);
    return li;
  }

  async function load(more = false) {
    $('herd-err').hidden = true;
    if (!more) herd.offset = 0;
    const seq = ++herd.seq; // a slow answer to an old search must not win
    const r = await api('GET', `/admin/herd?q=${encodeURIComponent(herd.q)}&offset=${herd.offset}`);
    if (seq !== herd.seq) return;
    const members = Array.isArray(r && r.members) ? r.members : [];
    const total = typeof (r && r.total) === 'number' ? r.total : members.length;
    if (!more) $('members').replaceChildren();
    for (const m of members) $('members').append(memberRow(m));
    herd.total = total;
    if (!herd.q) herd.unfilteredTotal = total;
    herd.offset += members.length;
    updateCount();
    onOverviewChanged();
  }

  let searchTimer = null;
  const destroy = () => {
    if (searchTimer != null) {
      clearTimerFn(searchTimer);
      searchTimer = null;
    }
  };
  $('herd-q').oninput = () => {
    clearTimerFn(searchTimer);
    searchTimer = null;
    const raw = $('herd-q').value.trim().toLowerCase();
    if ([...raw].length > 32) {
      showErrorIn(doc, 'herd-err', new Error('Search query is too long (max 32 characters).'));
      return;
    }
    $('herd-err').hidden = true;
    searchTimer = setTimerFn(() => {
      searchTimer = null;
      herd.q = raw;
      load(false).catch(e => showErrorIn(doc, 'herd-err', e));
    }, 250);
  };
  $('herd-form').onsubmit = ev => ev.preventDefault();
  $('herd-more').onclick = () => load(true).catch(e => showErrorIn(doc, 'herd-err', e));

  return { load, updateSoloOwner, getState: () => herd, destroy };
}
