import { copyToClipboard, formatTimestamp, setQR, showErrorIn } from './dom.js';

export function createPenCodeSection({
  doc,
  api,
  pressTwice,
  clipboard,
  getMe,
  getIsWork = () => false,
  onChanged = null,
  onAuditChanged = null,
  onMembersRevoked = null,
}) {
  const $ = id => doc.getElementById(id);
  let currentView = null;

  const codeNoun = () => (getIsWork() ? 'join code' : 'group code');

  const setInfo = msg => {
    const elInfo = $('pen-code-info');
    if (!elInfo) return;
    elInfo.textContent = msg || '';
    elInfo.hidden = !msg;
  };

  function render(view) {
    currentView = view;
    const me = getMe();
    const card = $('pen-code-card');
    if (!card) return;
    if (!me || !me.is_admin || !me.pen_code_supported || !view) {
      card.hidden = true;
      if (onChanged) onChanged(null);
      return;
    }
    card.hidden = false;

    const badge = $('pen-code-badge');
    if (badge) {
      badge.textContent = view.open ? 'Active' : 'Off';
      badge.className = view.open ? 'here' : 'tag';
    }
    if ($('pen-code-closed')) $('pen-code-closed').hidden = Boolean(view.open);
    if ($('pen-code-open')) $('pen-code-open').hidden = !view.open;

    if (!view.open) {
      if ($('pen-code-qr')) setQR($('pen-code-qr'), '', false);
      const closedCap = $('pen-code-closed-cap');
      if (closedCap) {
        if (typeof view.remaining_capacity === 'number' && view.remaining_capacity <= 0) {
          closedCap.textContent = 'This network has reached its member or device limit right now.';
          closedCap.hidden = false;
        } else if (typeof view.remaining_capacity === 'number' && view.remaining_capacity < 100) {
          const n = view.remaining_capacity;
          closedCap.textContent = view.capacity_bottleneck === 'device_cap'
            ? `Room for up to ${n} more join${n === 1 ? '' : 's'} right now (limited by device cap: ${view.devices_used}/${view.devices_max} devices used).`
            : `Room for up to ${n} more join${n === 1 ? '' : 's'} right now (limited by member cap: ${view.members_used}/${view.members_max} members used).`;
          closedCap.hidden = false;
        } else {
          closedCap.textContent = '';
          closedCap.hidden = true;
        }
      }
    } else {
      if ($('pen-code-meta')) {
        $('pen-code-meta').textContent =
          `${view.use_count || 0} of ${view.max_uses || 0} used \u00b7 Expires ${formatTimestamp(view.expires_at)}`;
      }
      const capNote = $('pen-code-cap-note');
      if (capNote) {
        const codeRem = Math.max(0, (view.max_uses || 0) - (view.use_count || 0));
        if (typeof view.remaining_capacity === 'number' && view.remaining_capacity < codeRem) {
          const n = view.remaining_capacity;
          capNote.textContent = view.capacity_bottleneck === 'device_cap'
            ? `Up to ${n} more join${n === 1 ? '' : 's'} can connect right now (${view.devices_used}/${view.devices_max} devices used).`
            : `Up to ${n} more join${n === 1 ? '' : 's'} can connect right now (${view.members_used}/${view.members_max} members used).`;
          capNote.hidden = false;
        } else {
          capNote.textContent = '';
          capNote.hidden = true;
        }
      }

      const hiddenAfterRestart = Boolean(view.code_hidden_after_restart || !view.url);
      if ($('pen-code-restart-note')) {
        $('pen-code-restart-note').hidden = !hiddenAfterRestart;
        if (hiddenAfterRestart) {
          $('pen-code-restart-note').textContent =
            `This ${codeNoun()} is still active, but its text isn't saved on disk and was cleared when the server restarted. People who already have it can still join until it expires, or replace it for a fresh link.`;
        }
      }
      if ($('pen-code-active-wrap')) {
        $('pen-code-active-wrap').hidden = hiddenAfterRestart;
      }
      if (hiddenAfterRestart) {
        if ($('pen-code-qr')) setQR($('pen-code-qr'), '', false);
      } else {
        if ($('pen-code-qr')) setQR($('pen-code-qr'), view.qr_svg, true);
        if ($('pen-code-url')) $('pen-code-url').textContent = view.url;
        if ($('pen-code-copy-url')) {
          $('pen-code-copy-url').textContent = 'Copy link';
          $('pen-code-copy-url').onclick = () => copyToClipboard(view.url, $('pen-code-copy-url'), clipboard);
        }
      }
    }

    let leakTarget = null;
    if (view.open && Array.isArray(view.removable_handles) && view.removable_handles.length > 0) {
      leakTarget = {
        id: view.id,
        isOpen: true,
        handles: view.removable_handles,
        skipped: Array.isArray(view.skipped_admin_handles) ? view.skipped_admin_handles : [],
      };
    } else if (
      view.recent_closed &&
      Array.isArray(view.recent_closed.removable_handles) &&
      view.recent_closed.removable_handles.length > 0
    ) {
      leakTarget = {
        id: view.recent_closed.id,
        isOpen: false,
        handles: view.recent_closed.removable_handles,
        skipped: Array.isArray(view.recent_closed.skipped_admin_handles)
          ? view.recent_closed.skipped_admin_handles
          : [],
      };
    }

    const leakBox = $('pen-code-leak');
    if (leakBox) {
      if (!leakTarget) {
        leakBox.hidden = true;
      } else {
        leakBox.hidden = false;
        const n = leakTarget.handles.length;
        const handlesList = leakTarget.handles.join(', ');
        if ($('pen-code-leak-summary')) {
          $('pen-code-leak-summary').textContent = leakTarget.isOpen
            ? `Leaked ${codeNoun()}? ${n} member${n === 1 ? '' : 's'} joined via this ${codeNoun()}: ${handlesList}.`
            : `Last closed ${codeNoun()} still has ${n} active member${n === 1 ? '' : 's'}: ${handlesList}.`;
        }
        const skipEl = $('pen-code-leak-skipped');
        if (skipEl) {
          if (leakTarget.skipped.length > 0) {
            skipEl.textContent =
              `Promoted admin/owner account${leakTarget.skipped.length === 1 ? '' : 's'} will not be removed automatically: ${leakTarget.skipped.join(', ')}.`;
            skipEl.hidden = false;
          } else {
            skipEl.textContent = '';
            skipEl.hidden = true;
          }
        }
        const revBtn = $('pen-code-revoke-btn');
        if (revBtn) {
          const baseLabel = leakTarget.isOpen
            ? `Turn off & remove ${n} member${n === 1 ? '' : 's'}`
            : `Remove ${n} member${n === 1 ? '' : 's'}`;
          revBtn.textContent = baseLabel;
          revBtn.disabled = false;
          revBtn.classList.remove('armed');
          const preview = leakTarget.handles.slice(0, 5).join(', ') + (n > 5 ? ', \u2026' : '');
          const confirmLabel = `Remove ${n} member${n === 1 ? '' : 's'} permanently? (${preview})`;
          const key = `pencode-revoke-${leakTarget.id}-${n}`;
          const targetID = leakTarget.id;
          revBtn.onclick = async () => {
            if (!pressTwice(key, revBtn, confirmLabel)) return;
            revBtn.disabled = true;
            if ($('pen-code-err')) $('pen-code-err').hidden = true;
            setInfo('');
            try {
              const rep = await api('POST', '/admin/pen-code/revoke-members', { pen_code_id: targetID });
              const removed = Array.isArray(rep && rep.removed) ? rep.removed : [];
              setInfo(
                removed.length > 0
                  ? `Removed ${removed.length} member${removed.length === 1 ? '' : 's'}: ${removed.join(', ')}.`
                  : 'No removable members found.',
              );
              await load();
              if (onMembersRevoked) await onMembersRevoked();
            } catch (e) {
              revBtn.disabled = false;
              showErrorIn(doc, 'pen-code-err', e);
            }
          };
        }
      }
    }

    if (onChanged) onChanged(view);
  }

  async function load() {
    const me = getMe();
    if (!me || !me.is_admin || !me.pen_code_supported) {
      if ($('pen-code-card')) $('pen-code-card').hidden = true;
      currentView = null;
      if (onChanged) onChanged(null);
      return null;
    }
    if ($('pen-code-err')) $('pen-code-err').hidden = true;
    const view = await api('GET', '/admin/pen-code');
    render(view);
    return view;
  }

  if ($('pen-code-open-form')) {
    $('pen-code-open-form').onsubmit = async ev => {
      ev.preventDefault();
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const ttl = ($('pen-code-ttl') && $('pen-code-ttl').value) || '24h';
      const rawMax = String(($('pen-code-max-uses') && $('pen-code-max-uses').value) || '').trim();
      const maxUses = Number(rawMax);
      if (!/^[0-9]+$/.test(rawMax) || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100) {
        showErrorIn(doc, 'pen-code-err', new Error('Max joins must be a whole number between 1 and 100.'));
        return;
      }
      const btn = $('pen-code-open-btn');
      if (btn) btn.disabled = true;
      try {
        const view = await api('POST', '/admin/pen-code', { ttl, max_uses: maxUses });
        render(view);
        setInfo(`Turned on ${codeNoun()}.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        if (btn) btn.disabled = false;
      }
    };
  }

  if ($('pen-code-extend-btn')) {
    $('pen-code-extend-btn').onclick = async () => {
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const ttl = ($('pen-code-extend-ttl') && $('pen-code-extend-ttl').value) || '24h';
      const btn = $('pen-code-extend-btn');
      btn.disabled = true;
      try {
        const view = await api('POST', '/admin/pen-code/extend', { ttl });
        render(view);
        setInfo(`Extended ${codeNoun()}.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        btn.disabled = false;
      }
    };
  }

  if ($('pen-code-rotate-btn')) {
    $('pen-code-rotate-btn').onclick = async () => {
      const btn = $('pen-code-rotate-btn');
      const key = 'pencode-rotate-' + (currentView && currentView.id ? currentView.id : 0);
      if (!pressTwice(key, btn, 'Replace? Old link stops working now')) return;
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const ttl = ($('pen-code-extend-ttl') && $('pen-code-extend-ttl').value) || '24h';
      const maxUses = (currentView && currentView.max_uses) || 10;
      btn.disabled = true;
      try {
        const view = await api('POST', '/admin/pen-code', { ttl, max_uses: maxUses });
        render(view);
        setInfo(`Replaced ${codeNoun()}. The old link no longer works.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        btn.disabled = false;
      }
    };
  }

  if ($('pen-code-close-btn')) {
    $('pen-code-close-btn').onclick = async () => {
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const btn = $('pen-code-close-btn');
      btn.disabled = true;
      try {
        const view = await api('DELETE', '/admin/pen-code');
        render(view);
        setInfo(`Turned off ${codeNoun()}.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        btn.disabled = false;
      }
    };
  }

  return { load, getView: () => currentView };
}
