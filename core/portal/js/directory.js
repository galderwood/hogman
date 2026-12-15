import { copyToClipboard, el, isValidHostname, presenceBadge } from './dom.js';

const SUBPEN_SLUG_RE = /^[a-z][a-z0-9-]{0,30}[a-z0-9]$/;
const DNS_SINGLE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_SUBPEN_SLUGS = new Set([
  'home',
  'ns',
  'control',
  'derp',
  'api',
  'gate',
  'www',
  'my',
  'nodes',
  'registrar',
  'search',
  'join',
  'admin',
  '_acme-challenge',
  'hogman',
  'hog',
  'pen',
]);

function cleanSubPenSlug(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!SUBPEN_SLUG_RE.test(s)) return '';
  if (RESERVED_SUBPEN_SLUGS.has(s) || /^ns[0-9]+$/.test(s) || s.startsWith('admin-')) return '';
  return s;
}

export function resolveScopedZone(doc, rawZone, win = null) {
  const explicit = String(rawZone || '').trim().toLowerCase().replace(/\.$/, '');
  const validExplicit = explicit && isValidHostname(explicit) && explicit.includes('.') ? explicit : '';

  const rawLocHost = (doc && doc.location && typeof doc.location.hostname === 'string' && doc.location.hostname)
    || (win && win.location && typeof win.location.hostname === 'string' && win.location.hostname)
    || '';
  const locHost = String(rawLocHost).trim().toLowerCase().replace(/\.$/, '');
  if (locHost) {
    if (!isValidHostname(locHost) || !locHost.startsWith('home.')) {
      return '';
    }
    const locZone = locHost.slice('home.'.length);
    if (!locZone || !locZone.includes('.') || !isValidHostname(locZone)) {
      return '';
    }
    if (explicit && explicit !== locZone) {
      return '';
    }
    return locZone;
  }
  return validExplicit;
}

function buildSiteItem(doc, s, { clipboard, nowMs }) {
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
  return li;
}

export function renderDirectory(doc, sites, optsOrNowMs = {}) {
  const opts = typeof optsOrNowMs === 'number' ? { nowMs: optsOrNowMs } : (optsOrNowMs || {});
  const {
    nowMs = Date.now(),
    clipboard = globalThis.navigator?.clipboard,
    zone = '',
    win = null,
  } = opts;
  const cleanZone = resolveScopedZone(doc, zone, win);
  const $ = id => doc.getElementById(id);
  const rawList = Array.isArray(sites) ? sites : [];
  // SP-MED-17: Fail closed when zone cannot be determined (render 0 sites)
  // and enforce strict single non-punycode DNS label <app>.<slug>.<zone> for sub-pens.
  const list = !cleanZone ? [] : rawList.filter(s => {
    if (!s || s.unlisted || !isValidHostname(s.name)) return false;
    const cleanHost = s.name.trim().toLowerCase().replace(/\.$/, '');
    const zoneSuffix = '.' + cleanZone;
    if (!cleanHost.endsWith(zoneSuffix) || cleanHost === 'home' + zoneSuffix || cleanHost.length <= zoneSuffix.length) {
      return false;
    }
    const rel = cleanHost.slice(0, -zoneSuffix.length);
    const relLabels = rel.split('.');
    if (relLabels.some(lbl => !DNS_SINGLE_LABEL_RE.test(lbl) || lbl.startsWith('xn--'))) {
      return false;
    }
    const slug = cleanSubPenSlug(s.subpen);
    if (s.subpen && !slug) return false;
    if (slug) {
      if (relLabels.length !== 2 || relLabels[1] !== slug) {
        return false;
      }
    }
    return true;
  });

  const parentSites = [];
  const subpenMap = new Map();
  for (const s of list) {
    const slug = cleanSubPenSlug(s.subpen);
    if (!slug) {
      parentSites.push(s);
      continue;
    }
    let group = subpenMap.get(slug);
    if (!group) {
      const displayName = String(s.subpen_name || '').trim() || slug;
      group = { slug, name: displayName, sites: [] };
      subpenMap.set(slug, group);
    } else if (group.name === group.slug && s.subpen_name && String(s.subpen_name).trim()) {
      group.name = String(s.subpen_name).trim();
    }
    group.sites.push(s);
  }
  const subpenGroups = Array.from(subpenMap.values()).sort((a, b) =>
    a.name.localeCompare(b.name) || a.slug.localeCompare(b.slug),
  );

  if ($('sites-err')) $('sites-err').hidden = true;

  const ul = $('directory');
  if (ul) ul.replaceChildren();

  const hasSubPenShares = subpenGroups.length > 0;
  if ($('sites')) {
    $('sites').hidden = parentSites.length === 0 && hasSubPenShares;
  }
  if ($('sites-empty')) {
    $('sites-empty').hidden = parentSites.length > 0 || hasSubPenShares;
  }

  if (ul) {
    for (const s of parentSites) {
      ul.append(buildSiteItem(doc, s, { clipboard, nowMs }));
    }
  }

  const subpenWrap = $('subpen-sections');
  if (subpenWrap) {
    subpenWrap.replaceChildren();
    subpenWrap.hidden = !hasSubPenShares;
    for (const group of subpenGroups) {
      const sec = el(doc, 'section', 'panel subpen-panel');
      const headingId = 'subpen-title-' + group.slug;
      sec.setAttribute('aria-labelledby', headingId);

      const head = el(doc, 'div', 'section-head');
      const headGroup = el(doc, 'div', 'subpen-head-group');
      const h2 = el(doc, 'h2', '', group.name);
      h2.id = headingId;
      headGroup.append(h2);
      if (group.name.toLowerCase() !== group.slug) {
        headGroup.append(el(doc, 'span', 'subpen-slug-tag', group.slug));
      }
      head.append(headGroup);
      head.append(el(doc, 'span', 'subpen-scope-pill', 'Sub-pen'));

      const grid = el(doc, 'ul', 'devices site-grid');
      for (const s of group.sites) {
        grid.append(buildSiteItem(doc, s, { clipboard, nowMs }));
      }
      sec.append(head, grid);
      subpenWrap.append(sec);
    }
  }

  return list.length;
}
