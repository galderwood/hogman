import { copyToClipboard, el, formatTimestamp, setQR, showErrorIn } from './dom.js';

export const HERD_SEARCH_MIN_MEMBERS = 10;

const ROLE_OPTIONS = Object.freeze([
  ['member', 'Member'],
  ['admin', 'Admin'],
  ['owner', 'Owner'],
]);

export function createHerdSection({
  doc,
  api,
  clipboard = null,
  getMe,
  getIsWork,
  onAfterKick,
  onAuditChanged,
  onOverviewChanged,
  onPendingKeysChanged = null,
  onPenCodeChanged = null,
  onOwnersChanged = null,
  setTimerFn = (fn, ms) => setTimeout(fn, ms),
  clearTimerFn = id => clearTimeout(id),
}) {
  const $ = id => doc.getElementById(id);
  const herd = { q: '', offset: 0, total: 0, unfilteredTotal: null, seq: 0 };
  const closeDrawerByRow = new WeakMap();
  const clearRelinkByKeyId = new Map();

  function updateSearchVisibility() {
    const form = $('herd-form');
    if (!form) return;
    const totalKnown = herd.unfilteredTotal !== null ? herd.unfilteredTotal : herd.total;
    form.hidden = !(herd.q || totalKnown >= HERD_SEARCH_MIN_MEMBERS);
  }

  function updateCount() {
    const shown = $('members').children.length;
    const isWork = getIsWork();
    $('herd-count').textContent = herd.q
      ? `${herd.total} match${herd.total === 1 ? '' : 'es'} for “${herd.q}”`
      : `${herd.total} ${isWork ? (herd.total === 1 ? 'member' : 'members') : 'in the pen'}${shown < herd.total ? `, showing ${shown}` : ''}`;
    $('herd-more').hidden = shown >= herd.total;
    updateSearchVisibility();
  }

  function updateSoloOwner() {
    const me = getMe();
    const banner = $('solo-owner');
    if (banner) banner.hidden = !(me && me.is_owner && me.owners === 1);
  }

  function closeOtherDrawers(except) {
    for (const row of $('members').children) {
      if (row === except) continue;
      const closeFn = closeDrawerByRow.get(row);
      if (closeFn) {
        closeFn();
        continue;
      }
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
    const personalDevices = typeof m.personal_devices === 'number' ? m.personal_devices : m.devices;
    const needsLink = m.status === 'active' && personalDevices === 0;
    const devText = `${m.devices} device${m.devices === 1 ? '' : 's'}`;
    if (needsLink) {
      const needsLabel = m.devices > 0 ? '0 personal \u00b7 Needs link' : `${devText} \u00b7 Needs link`;
      rightCol.append(el(doc, 'span', 'small member-devices member-needs-link', needsLabel));
    } else {
      rightCol.append(el(doc, 'span', 'muted small member-devices', devText));
    }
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

    const confirmBox = el(doc, 'div', 'drawer-confirm');
    confirmBox.hidden = true;
    confirmBox.setAttribute('role', 'region');
    confirmBox.setAttribute('aria-live', 'polite');

    const relinkBox = el(doc, 'div', 'drawer-relink link-reveal');
    relinkBox.hidden = true;
    relinkBox.setAttribute('role', 'region');
    relinkBox.setAttribute('aria-live', 'polite');

    let pendingTrigger = null;
    let busy = false;
    let activeRelinkKeyId = null;

    const clearRelink = () => {
      if (activeRelinkKeyId != null) {
        if (clearRelinkByKeyId.get(activeRelinkKeyId) === clearRelink) {
          clearRelinkByKeyId.delete(activeRelinkKeyId);
        }
        activeRelinkKeyId = null;
      }
      relinkBox.hidden = true;
      relinkBox.replaceChildren();
    };

    const clearConfirm = ({ restoreFocus = false } = {}) => {
      const prev = pendingTrigger;
      if (prev && prev.classList) prev.classList.remove('pending');
      pendingTrigger = null;
      confirmBox.hidden = true;
      confirmBox.className = 'drawer-confirm';
      confirmBox.replaceChildren();
      if (restoreFocus && prev && typeof prev.focus === 'function') {
        prev.focus();
      }
    };

    const redraw = () => {
      clearRelink();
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

    const openConfirm = ({ trigger, message, confirmLabel, danger = false, run }) => {
      if (busy) return;
      if (pendingTrigger === trigger && !confirmBox.hidden) {
        clearConfirm();
        return;
      }
      clearConfirm();
      pendingTrigger = trigger;
      if (trigger && trigger.classList) trigger.classList.add('pending');
      confirmBox.className = danger ? 'drawer-confirm is-danger' : 'drawer-confirm';

      const textEl = el(doc, 'p', 'drawer-confirm-text', message);
      const actionsEl = el(doc, 'div', 'drawer-confirm-actions');
      const goBtn = el(doc, 'button', danger ? 'btn-danger drawer-confirm-go' : 'primary drawer-confirm-go', confirmLabel);
      goBtn.type = 'button';
      const cancelBtn = el(doc, 'button', 'link drawer-confirm-cancel', 'Cancel');
      cancelBtn.type = 'button';

      cancelBtn.onclick = () => clearConfirm({ restoreFocus: true });
      goBtn.onclick = async () => {
        if (busy) return;
        busy = true;
        goBtn.disabled = true;
        cancelBtn.disabled = true;
        $('herd-err').hidden = true;
        try {
          await run();
        } catch (e) {
          busy = false;
          goBtn.disabled = false;
          cancelBtn.disabled = false;
          showErrorIn(doc, 'herd-err', e);
        }
      };

      actionsEl.append(goBtn, cancelBtn);
      confirmBox.replaceChildren(textEl, actionsEl);
      confirmBox.hidden = false;
    };

    if (me.is_owner) {
      const roleBlock = el(doc, 'div', 'drawer-block drawer-role-block');
      const roleGroup = el(doc, 'div', 'drawer-group');
      roleGroup.append(el(doc, 'span', 'drawer-label', 'Role'));

      const segGroup = el(doc, 'div', 'seg-group role-seg');
      segGroup.setAttribute('role', 'group');
      segGroup.setAttribute('aria-label', `Role for ${m.handle}`);

      const roleButtons = [];
      const setRoleButtonsDisabled = flag => {
        for (const btn of roleButtons) btn.disabled = flag;
      };

      const applyRole = async targetRole => {
        setRoleButtonsDisabled(true);
        $('herd-err').hidden = true;
        try {
          await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/role`, { role: targetRole });
          const prevRole = m.role;
          m.role = targetRole;
          const ownerDelta = m.status === 'active'
            ? (targetRole === 'owner' ? 1 : 0) - (prevRole === 'owner' ? 1 : 0)
            : 0;
          if (ownerDelta !== 0) {
            me.owners = Math.max(1, (me.owners || 1) + ownerDelta);
          }
          redraw();
          updateSoloOwner();
          onOverviewChanged();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
          if ((prevRole === 'owner' || targetRole === 'owner') && onOwnersChanged) {
            onOwnersChanged();
          }
        } catch (e) {
          setRoleButtonsDisabled(false);
          throw e;
        }
      };

      for (const [roleVal, roleLabel] of ROLE_OPTIONS) {
        const active = m.role === roleVal;
        const btn = el(doc, 'button', active ? 'seg active' : 'seg', roleLabel);
        btn.type = 'button';
        btn.dataset.role = roleVal;
        btn.setAttribute('aria-pressed', String(active));
        btn.onclick = async () => {
          if (busy) return;
          if (roleVal === m.role) {
            clearConfirm();
            return;
          }
          if (roleVal === 'owner') {
            openConfirm({
              trigger: btn,
              message: `Make ${m.handle} an owner? Owners can do everything you can, including demoting or removing you.`,
              confirmLabel: 'Make owner',
              danger: false,
              run: () => applyRole('owner'),
            });
            return;
          }
          if (m.role === 'owner') {
            openConfirm({
              trigger: btn,
              message: roleVal === 'admin'
                ? `Change ${m.handle} from owner to admin? They will keep invite and member controls, but lose owner controls.`
                : `Change ${m.handle} from owner to member? They will lose admin and owner controls.`,
              confirmLabel: `Make ${roleVal}`,
              danger: false,
              run: () => applyRole(roleVal),
            });
            return;
          }
          clearConfirm();
          busy = true;
          try {
            await applyRole(roleVal);
          } catch (e) {
            busy = false;
            showErrorIn(doc, 'herd-err', e);
          }
        };
        roleButtons.push(btn);
        segGroup.append(btn);
      }

      roleGroup.append(segGroup);
      roleBlock.append(
        roleGroup,
        el(
          doc,
          'p',
          'muted small role-hint',
          isWork
            ? 'Member: use & share · Admin: invite & manage members · Owner: full control, roles & billing'
            : 'Member: open & share · Admin: invite & manage members · Owner: full control, roles & billing',
        ),
      );
      drawer.append(roleBlock);
    }

    const accessGroup = el(doc, 'div', 'drawer-group drawer-access');
    accessGroup.append(el(doc, 'span', 'drawer-label', 'Access'));

    if (m.status === 'suspended') {
      const resumeBtn = el(doc, 'button', 'link', 'Resume');
      resumeBtn.type = 'button';
      resumeBtn.onclick = async () => {
        if (busy) return;
        clearConfirm();
        busy = true;
        resumeBtn.disabled = true;
        $('herd-err').hidden = true;
        try {
          await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/resume`, {});
          m.status = 'active';
          if (m.role === 'owner') {
            me.owners = (me.owners || 1) + 1;
            updateSoloOwner();
            onOverviewChanged();
            if (onOwnersChanged) onOwnersChanged();
          }
          redraw();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
        } catch (e) {
          busy = false;
          resumeBtn.disabled = false;
          showErrorIn(doc, 'herd-err', e);
        }
      };
      accessGroup.append(resumeBtn);
    } else {
      const suspendBtn = el(doc, 'button', 'link', 'Suspend');
      suspendBtn.type = 'button';
      suspendBtn.onclick = () => {
        openConfirm({
          trigger: suspendBtn,
          message: isWork
            ? `Suspend ${m.handle}? Cuts off all their devices in ~2 seconds. You can resume them later.`
            : `Suspend ${m.handle}? Cuts off all their devices at once. You can resume them later.`,
          confirmLabel: 'Suspend',
          danger: false,
          run: async () => {
            await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/suspend`, {
              reason: isWork ? 'suspended from the portal' : 'suspended from the home page',
            });
            m.status = 'suspended';
            if (m.role === 'owner') {
              me.owners = Math.max(1, (me.owners || 1) - 1);
              updateSoloOwner();
              onOverviewChanged();
              if (onOwnersChanged) onOwnersChanged();
            }
            redraw();
            onAuditChanged();
            if (onPenCodeChanged) onPenCodeChanged();
          },
        });
      };
      accessGroup.append(suspendBtn);
    }

    const kickBtn = el(doc, 'button', 'link danger', isWork ? 'Remove' : 'Kick');
    kickBtn.type = 'button';
    kickBtn.onclick = () => {
      openConfirm({
        trigger: kickBtn,
        message: isWork
          ? `Remove ${m.handle} permanently? Cuts off all their devices, ends membership, and retires their handle and site names.`
          : `Kick ${m.handle} for good? Cuts off all their devices, ends their membership, and permanently retires their handle and shared names.`,
        confirmLabel: isWork ? 'Remove permanently' : 'Kick for good',
        danger: true,
        run: async () => {
          await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/kick`, {
            reason: isWork ? 'removed from the portal' : 'kicked from the home page',
          });
          const wasActiveOwner = m.role === 'owner' && m.status === 'active';
          li.remove();
          herd.total = Math.max(0, herd.total - 1);
          herd.offset = Math.max(0, herd.offset - 1);
          if (herd.unfilteredTotal !== null) {
            herd.unfilteredTotal = Math.max(0, herd.unfilteredTotal - 1);
          }
          if (wasActiveOwner) {
            me.owners = Math.max(1, (me.owners || 1) - 1);
            updateSoloOwner();
          }
          updateCount();
          onOverviewChanged();
          onAfterKick();
        },
      });
    };
    accessGroup.append(kickBtn);

    if (needsLink) {
      const deviceGroup = el(doc, 'div', 'drawer-group drawer-device');
      deviceGroup.append(el(doc, 'span', 'drawer-label', 'Device'));
      const relinkBtn = el(doc, 'button', 'link member-relink-btn', 'Send device link');
      relinkBtn.type = 'button';

      const mintDeviceLink = async () => {
        relinkBtn.disabled = true;
        $('herd-err').hidden = true;
        try {
          const r = await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/device-link`, {});
          clearConfirm();
          clearRelink();
          if (r && r.id != null) {
            activeRelinkKeyId = r.id;
            clearRelinkByKeyId.set(r.id, clearRelink);
          }

          const qrWrap = el(doc, 'div', 'qr');
          const qrImg = el(doc, 'img', 'relink-qr');
          qrImg.setAttribute('alt', `QR code for ${m.handle} device link`);
          setQR(qrImg, r && r.join_qr_svg, true);

          const info = el(doc, 'div', 'info');
          const hintText = isWork
            ? `Single-use reconnect link for ${m.handle} \u2014 expires in 1 hour. Deliver directly to the user; never post in shared channels or logs.`
            : `Single-use link for ${m.handle} \u2014 expires in 1 hour. Send it directly to them (never post publicly). Cancels automatically once used.`;
          info.append(el(doc, 'p', 'relink-hint', hintText));
          const linkBox = el(doc, 'div', 'linkbox relink-url', (r && r.join_link) || '');
          info.append(linkBox);

          const copyRow = el(doc, 'p', 'copy-row');
          const copyBtn = el(doc, 'button', 'relink-copy', 'Copy link');
          copyBtn.type = 'button';
          copyBtn.onclick = () => copyToClipboard((r && r.join_link) || '', copyBtn, clipboard);
          const doneBtn = el(doc, 'button', 'link relink-done', 'Done');
          doneBtn.type = 'button';
          doneBtn.onclick = () => clearRelink();
          const metaParts = [];
          if (r && r.expires_at) metaParts.push(`Expires ${formatTimestamp(r.expires_at)}`);
          if (r && r.revoked_previous > 0) metaParts.push('Replaced previous unused link');
          const expSpan = el(doc, 'span', 'muted small relink-exp', metaParts.join(' \u00b7 '));
          copyRow.append(copyBtn, doneBtn, expSpan);
          info.append(copyRow);

          qrWrap.append(qrImg, info);
          relinkBox.replaceChildren(qrWrap);
          relinkBox.hidden = false;

          onAuditChanged();
          if (onPendingKeysChanged) onPendingKeysChanged();
        } finally {
          busy = false;
          relinkBtn.disabled = false;
        }
      };

      relinkBtn.onclick = async () => {
        if (busy) return;
        if (m.role === 'owner' || m.role === 'admin') {
          const roleLabel = m.role === 'owner' ? 'Owner' : 'Admin';
          openConfirm({
            trigger: relinkBtn,
            message: `Create a 1-hour device link for ${m.handle} (${roleLabel})? Anyone with this link joins as ${m.handle}.`,
            confirmLabel: 'Confirm',
            danger: false,
            run: mintDeviceLink,
          });
          return;
        }
        clearConfirm();
        busy = true;
        try {
          await mintDeviceLink();
        } catch (e) {
          showErrorIn(doc, 'herd-err', e);
        }
      };
      deviceGroup.append(relinkBtn);
      drawer.append(deviceGroup);
    }

    drawer.append(accessGroup, confirmBox, relinkBox);

    const toggle = el(doc, 'button', 'link manage-btn', 'Manage');
    toggle.type = 'button';
    toggle.setAttribute('aria-expanded', 'false');
    const closeThisDrawer = () => {
      clearConfirm();
      clearRelink();
      if (!drawer.hidden) {
        drawer.hidden = true;
        toggle.setAttribute('aria-expanded', 'false');
        toggle.textContent = 'Manage';
      }
    };
    closeDrawerByRow.set(li, closeThisDrawer);

    toggle.onclick = () => {
      const opening = drawer.hidden;
      if (opening) {
        closeOtherDrawers(li);
        drawer.hidden = false;
        toggle.setAttribute('aria-expanded', 'true');
        toggle.textContent = 'Close';
      } else {
        closeThisDrawer();
      }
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
    if (!more) {
      clearRelinkByKeyId.clear();
      $('members').replaceChildren();
    }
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

  const notifyKeyCancelled = id => {
    const fn = clearRelinkByKeyId.get(id);
    if (fn) fn();
  };

  return { load, updateSoloOwner, notifyKeyCancelled, getState: () => herd, destroy };
}
