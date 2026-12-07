import { copyToClipboard, el, formatTimestamp, setQR, showErrorIn } from './dom.js';

export function createInvitesSection({ doc, api, pressTwice, clipboard, getMe }) {
  const $ = id => doc.getElementById(id);
  let activeInviteId = null;

  function clearActiveInvite() {
    activeInviteId = null;
    if ($('invite-new')) $('invite-new').hidden = true;
    if ($('invite-link')) $('invite-link').textContent = '';
    if ($('invite-qr')) setQR($('invite-qr'), '', false);
  }

  async function load() {
    const me = getMe();
    const all = me.is_admin ? await api('GET', '/admin/invites?open=1') : (await api('GET', '/me')).invites;
    const open = (all || []).filter(i => i.state === 'open');
    const ul = $('invites');
    ul.replaceChildren();
    $('invites-title').hidden = open.length === 0;
    for (const i of open) {
      const li = el(doc, 'li');
      li.append(el(doc, 'span', 'grow', i.note || `invite #${i.id}`));
      if (i.role === 'admin') li.append(el(doc, 'span', 'tag', 'admin'));
      li.append(el(doc, 'span', 'muted small', `until ${formatTimestamp(i.expires_at)}`));
      const rv = el(doc, 'button', 'link danger', 'Revoke');
      rv.type = 'button';
      rv.onclick = async () => {
        if (!pressTwice('inv' + i.id, rv, 'Press again to revoke')) return;
        rv.disabled = true;
        $('invite-err').hidden = true;
        try {
          await api('DELETE', '/invites/' + i.id);
        } catch (e) {
          rv.disabled = false;
          showErrorIn(doc, 'invite-err', e);
          return;
        }
        if (activeInviteId != null && activeInviteId === i.id) {
          clearActiveInvite();
        }
        await load().catch(e => showErrorIn(doc, 'invite-err', e));
      };
      li.append(rv);
      ul.append(li);
    }
  }

  $('invite-form').onsubmit = async ev => {
    ev.preventDefault();
    $('invite-err').hidden = true;
    const note = $('invite-note').value.trim();
    if ([...note].length > 256) {
      showErrorIn(doc, 'invite-err', new Error('Invite note must be at most 256 characters.'));
      return;
    }
    $('invite-make').disabled = true;
    try {
      const r = await api('POST', '/invites', { note });
      activeInviteId = r.id ?? null;
      setQR($('invite-qr'), r.qr_svg, true);
      $('invite-link').textContent = r.url;
      $('invite-exp').textContent = `Works once, until ${formatTimestamp(r.expires_at)}.`;
      $('invite-copy').textContent = 'Copy link';
      $('invite-copy').onclick = () => copyToClipboard(r.url, $('invite-copy'), clipboard);
      $('invite-new').hidden = false;
      $('invite-note').value = '';
      await load();
    } catch (e) {
      showErrorIn(doc, 'invite-err', e);
    } finally {
      $('invite-make').disabled = false;
    }
  };

  return { load };
}
