import { copyToClipboard, el, isValidHostname, presenceBadge } from './dom.js';

export function renderDirectory(doc, sites, optsOrNowMs = {}) {
  const opts = typeof optsOrNowMs === 'number' ? { nowMs: optsOrNowMs } : (optsOrNowMs || {});
  const {
    nowMs = Date.now(),
    clipboard = globalThis.navigator?.clipboard,
    zone = '',
  } = opts;
  const cleanZone = isValidHostname(zone) ? String(zone).trim().toLowerCase() : '';
  const $ = id => doc.getElementById(id);
  const rawList = Array.isArray(sites) ? sites : [];
  const list = rawList.filter(s => {
    if (!s || s.unlisted || !isValidHostname(s.name)) return false;
    if (cleanZone) {
      const cleanHost = s.name.trim().toLowerCase();
      if (!cleanHost.endsWith('.' + cleanZone) || cleanHost === 'home.' + cleanZone) {
        return false;
      }
    }
    return true;
  });

  if ($('sites')) $('sites').hidden = false;
  if ($('sites-err')) $('sites-err').hidden = true;

  const ul = $('directory');
  if (ul) ul.replaceChildren();
  if ($('sites-empty')) $('sites-empty').hidden = list.length > 0;
  if (!ul) return list.length;

  for (const s of list) {
    const cleanHost = s.name.trim().toLowerCase();
    const siteURL = 'https://' + cleanHost;
    const hasFriendlyLabel = Boolean(s.private && s.note);

    const li = doc.createElement('li');
    const main = el(doc, 'div', 'site-main');
    const head = el(doc, 'div', 'site-head');

    const linkEl = doc.createElement('a');
    linkEl.href = siteURL;
    linkEl.rel = 'noopener noreferrer';
    linkEl.className = hasFriendlyLabel ? 'site-link site-link-label' : 'site-link';
    linkEl.textContent = hasFriendlyLabel ? s.note : cleanHost;
    head.append(linkEl);

    const badge = presenceBadge(doc, s.online, s.last_seen, nowMs);
    if (badge) head.append(badge);
    main.append(head);

    if (hasFriendlyLabel) {
      main.append(el(doc, 'div', 'muted small site-host', cleanHost));
    } else if (s.note) {
      main.append(el(doc, 'div', 'muted small site-note', s.note));
    }

    const foot = el(doc, 'div', 'site-foot');
    const by = el(doc, 'span', 'muted small site-owner', s.member ? `run by ${s.member}` : '');
    const actions = el(doc, 'div', 'site-actions');

    const copyBtn = el(doc, 'button', 'link small', 'Copy URL');
    copyBtn.type = 'button';
    copyBtn.onclick = () => copyToClipboard(siteURL, copyBtn, clipboard);
    actions.append(copyBtn);

    foot.append(by, actions);
    li.append(main, foot);
    ul.append(li);
  }
  return list.length;
}
