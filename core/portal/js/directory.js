import { copyToClipboard, el, isValidHostname, presenceBadge, safeHttpsURL } from './dom.js';

const SUBPEN_SLUG_RE = /^[a-z][a-z0-9-]{0,30}[a-z0-9]$/;
const DNS_SINGLE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PORT_SHARE_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const VALID_PORT_PROTOS = new Set(['tcp', 'udp', 'tcp+udp']);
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
const RESERVED_PORT_SHARE_NAMES = new Set([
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
]);

function cleanSubPenSlug(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!SUBPEN_SLUG_RE.test(s)) return '';
  if (RESERVED_SUBPEN_SLUGS.has(s) || /^ns[0-9]+$/.test(s) || s.startsWith('admin-')) return '';
  return s;
}

function isValidPortShareLabel(label) {
  if (!PORT_SHARE_NAME_RE.test(label)) return false;
  if (
    RESERVED_PORT_SHARE_NAMES.has(label) ||
    /^ns[0-9]*$/.test(label) ||
    label.startsWith('xn--') ||
    label.startsWith('admin-')
  ) {
    return false;
  }
  return true;
}

function isValidPortShareNameForScope(subpen, name) {
  if (!name || name.startsWith('.') || name.endsWith('.')) return false;
  const labels = name.split('.');
  if (subpen) {
    if (labels.length !== 1) return false;
    return isValidPortShareLabel(labels[0]);
  }
  if (labels.length < 1 || labels.length > 2) return false;
  if (!isValidPortShareLabel(labels[0])) return false;
  if (labels.length === 2) {
    const handle = labels[1];
    if (!SUBPEN_SLUG_RE.test(handle)) return false;
    if (
      RESERVED_PORT_SHARE_NAMES.has(handle) ||
      /^ns[0-9]*$/.test(handle) ||
      handle.startsWith('xn--') ||
      handle.startsWith('admin-')
    ) {
      return false;
    }
  }
  return true;
}

function cleanPortShare(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const rawSubPen = String(raw.subpen || '').trim().toLowerCase();
  const subpen = rawSubPen ? cleanSubPenSlug(rawSubPen) : '';
  if (rawSubPen && !subpen) return null;
  const name = String(raw.name || '').trim().toLowerCase();
  if (!isValidPortShareNameForScope(subpen, name)) return null;
  const proto = String(raw.proto || '').trim().toLowerCase();
  if (!VALID_PORT_PROTOS.has(proto)) return null;
  const rawPorts = Array.isArray(raw.ports) ? raw.ports : [];
  if (rawPorts.length === 0 || rawPorts.length > 4) return null;
  const ports = [];
  for (let i = 0; i < rawPorts.length; i++) {
    const p = Number(rawPorts[i]);
    if (!Number.isInteger(p) || p < 1024 || p > 65535) return null;
    if (i > 0 && p !== ports[i - 1] + 1) return null;
    ports.push(p);
  }

  return {
    name,
    subpen,
    subpen_name: subpen ? String(raw.subpen_name || '').trim() : '',
    proto,
    ports,
    member: String(raw.member_handle || raw.member || '').trim(),
    note: String(raw.note || '').trim(),
    online: typeof raw.online === 'boolean' ? raw.online : undefined,
    last_seen: raw.last_seen || '',
  };
}

function formatPortRange(ports) {
  if (!ports || !ports.length) return '';
  if (ports.length === 1) return String(ports[0]);
  return `${ports[0]}-${ports[ports.length - 1]}`;
}

function formatTunnelCommand(ps, cleanZone) {
  let cmd = `hogman tunnel ${ps.name}`;
  if (ps.subpen) {
    cmd += ` --subpen ${ps.subpen}`;
  }
  const dot = cleanZone.indexOf('.');
  const shortPen = dot > 0 ? cleanZone.slice(0, dot) : '';
  if (shortPen && DNS_SINGLE_LABEL_RE.test(shortPen)) {
    cmd += ` --pen ${shortPen}`;
  }
  return cmd;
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

function buildPortShareItem(doc, ps, { clipboard, nowMs, zone, dashboardURL }) {
  const cmd = formatTunnelCommand(ps, zone);
  const protoText = `${ps.proto.toUpperCase()} ${formatPortRange(ps.ports)}`;
  const safeDash = safeHttpsURL(dashboardURL);

  const li = el(doc, 'li', 'port-share-item');
  const main = el(doc, 'div', 'site-main');
  const head = el(doc, 'div', 'site-head');

  head.append(el(doc, 'span', 'site-link site-link-label', ps.name));
  head.append(el(doc, 'span', 'port-proto-pill', protoText));

  const badge = presenceBadge(doc, ps.online, ps.last_seen, nowMs);
  if (badge) head.append(badge);
  main.append(head);

  if (ps.note) {
    main.append(el(doc, 'div', 'muted small site-note', ps.note));
  }
  main.append(el(doc, 'div', 'muted small site-host', cmd));

  const foot = el(doc, 'div', 'site-foot');
  const by = el(doc, 'span', 'muted small site-owner', ps.member ? `run by ${ps.member}` : '');
  const actions = el(doc, 'div', 'site-actions');

  const copyBtn = el(doc, 'button', 'link small', `Copy 'hogman tunnel ${ps.name}'`);
  copyBtn.type = 'button';
  copyBtn.onclick = () => copyToClipboard(cmd, copyBtn, clipboard);
  actions.append(copyBtn);

  if (safeDash) {
    const dashLink = el(doc, 'a', 'link small', 'Open in Dashboard \u2192');
    dashLink.href = safeDash;
    dashLink.rel = 'noopener noreferrer';
    actions.append(dashLink);
  }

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
    portShares = [],
    dashboardURL = '',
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

  const rawPortShares = Array.isArray(portShares) ? portShares : [];
  const validPortShares = !cleanZone
    ? []
    : rawPortShares.map(cleanPortShare).filter(Boolean);

  const parentSites = [];
  const parentPortShares = [];
  const subpenMap = new Map();
  const ensureGroup = (slug, rawName) => {
    let group = subpenMap.get(slug);
    const cleanName = String(rawName || '').trim();
    if (!group) {
      group = { slug, name: cleanName || slug, sites: [], portShares: [] };
      subpenMap.set(slug, group);
    } else if (group.name === group.slug && cleanName) {
      group.name = cleanName;
    }
    return group;
  };

  for (const s of list) {
    const slug = cleanSubPenSlug(s.subpen);
    if (!slug) {
      parentSites.push(s);
      continue;
    }
    ensureGroup(slug, s.subpen_name).sites.push(s);
  }
  for (const ps of validPortShares) {
    if (!ps.subpen) {
      parentPortShares.push(ps);
      continue;
    }
    ensureGroup(ps.subpen, ps.subpen_name).portShares.push(ps);
  }

  const subpenGroups = Array.from(subpenMap.values()).sort((a, b) =>
    a.name.localeCompare(b.name) || a.slug.localeCompare(b.slug),
  );

  if ($('sites-err')) $('sites-err').hidden = true;

  const ul = $('directory');
  if (ul) ul.replaceChildren();

  const portGrid = $('port-shares-grid');
  if (portGrid) portGrid.replaceChildren();

  const hasParentPortShares = parentPortShares.length > 0;
  const hasSubPenShares = subpenGroups.length > 0;
  if ($('sites')) {
    $('sites').hidden = parentSites.length === 0 && (hasParentPortShares || hasSubPenShares);
  }
  if ($('sites-empty')) {
    $('sites-empty').hidden = parentSites.length > 0 || hasParentPortShares || hasSubPenShares;
  }

  if (ul) {
    for (const s of parentSites) {
      ul.append(buildSiteItem(doc, s, { clipboard, nowMs }));
    }
  }

  if ($('port-shares')) {
    $('port-shares').hidden = !hasParentPortShares;
  }
  if (portGrid) {
    for (const ps of parentPortShares) {
      portGrid.append(buildPortShareItem(doc, ps, { clipboard, nowMs, zone: cleanZone, dashboardURL }));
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
      sec.append(head);

      if (group.sites.length > 0) {
        const grid = el(doc, 'ul', 'devices site-grid');
        for (const s of group.sites) {
          grid.append(buildSiteItem(doc, s, { clipboard, nowMs }));
        }
        sec.append(grid);
      }

      if (group.portShares.length > 0) {
        sec.append(el(doc, 'h3', 'subpen-games-head', 'Games & Ports'));
        const psGrid = el(doc, 'ul', 'devices site-grid port-share-grid');
        for (const ps of group.portShares) {
          psGrid.append(buildPortShareItem(doc, ps, { clipboard, nowMs, zone: cleanZone, dashboardURL }));
        }
        sec.append(psGrid);
      }

      subpenWrap.append(sec);
    }
  }

  return list.length + validPortShares.length;
}
