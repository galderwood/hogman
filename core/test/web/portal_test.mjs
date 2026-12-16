import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import test from 'node:test';

import { createApiClient } from '../../portal/js/api.js';
import { renderBillingBanner } from '../../portal/js/billing.js';
import { renderDirectory } from '../../portal/js/directory.js';
import {
  buildDashboardURL,
  copyToClipboard,
  formatUTCDate,
  formatUTCTime,
  isValidDashboardHost,
  isValidHostname,
  isValidHttpsURL,
  pensParentZone,
  relativeTime,
} from '../../portal/js/dom.js';
import { applyWorkTheme } from '../../portal/js/theme.js';
import { initPortal } from '../../portal/portal.js';

class FakeClassList {
  constructor() {
    this.set = new Set();
  }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
  toggle(c, force) {
    if (force === undefined) {
      if (this.set.has(c)) this.set.delete(c);
      else this.set.add(c);
    } else if (force) {
      this.set.add(c);
    } else {
      this.set.delete(c);
    }
  }
}

class FakeNode {
  constructor(tag, id = '') {
    this.tag = tag;
    this.id = id;
    this.type = '';
    this.className = '';
    this.classList = new FakeClassList();
    this.hidden = false;
    this.disabled = false;
    this.isConnected = true;
    this.value = '';
    this.textContent = '';
    this.dataset = {};
    this.attrs = {};
    this.children = [];
    this.onclick = null;
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  removeAttribute(k) {
    delete this.attrs[k];
    if (k === 'href') delete this.href;
  }
  addEventListener() {}
  removeEventListener() {}
  remove() { this.isConnected = false; }
  append(...nodes) {
    for (const n of nodes) {
      if (n && typeof n === 'object') {
        Object.defineProperty(n, 'parentNode', { value: this, writable: true, configurable: true, enumerable: false });
      }
      this.children.push(n);
    }
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }
  querySelector(sel) {
    const cls = sel.startsWith('.') ? sel.slice(1) : null;
    for (const c of this.children) {
      if (c && typeof c === 'object') {
        if (cls && typeof c.className === 'string' && c.className.split(/\s+/).includes(cls)) return c;
        if (typeof c.querySelector === 'function') {
          const hit = c.querySelector(sel);
          if (hit) return hit;
        }
      }
    }
    return null;
  }
}

function makeFakeDoc(ids = []) {
  const byId = Object.fromEntries(ids.map(id => [id, new FakeNode('div', id)]));
  const doc = {
    hidden: false,
    visibilityState: 'visible',
    title: '',
    documentElement: { dataset: {} },
    body: { classList: new FakeClassList() },
    getElementById: id => byId[id] || null,
    createElement: tag => {
      const node = new FakeNode(tag);
      node.ownerDocument = doc;
      return node;
    },
    createTextNode: text => ({ textContent: String(text) }),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
    removeEventListener() {},
  };
  for (const node of Object.values(byId)) {
    node.ownerDocument = doc;
  }
  return { byId, doc };
}

function findButton(root, label) {
  if (root.tag === 'button' && root.textContent === label) return root;
  for (const child of root.children || []) {
    const found = findButton(child, label);
    if (found) return found;
  }
  return null;
}

function findAllButtons(root, out = []) {
  if (root.tag === 'button') out.push(root);
  for (const child of root.children || []) {
    if (child && typeof child === 'object') findAllButtons(child, out);
  }
  return out;
}

function findByTag(root, tag) {
  if (root.tag === tag) return root;
  for (const child of root.children || []) {
    const found = findByTag(child, tag);
    if (found) return found;
  }
  return null;
}

function collectText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  let out = node.textContent || '';
  for (const c of node.children || []) out += ' ' + collectText(c);
  return out;
}

test('createApiClient sends no-store JSON requests and extracts server or HTTP errors', async () => {
  const calls = [];
  const api = createApiClient(async (url, opts) => {
    calls.push([url, opts]);
    if (url === '/api/ok') {
      return { ok: true, status: 200, async json() { return { hello: 'world' }; } };
    }
    if (url === '/api/err-msg') {
      return { ok: false, status: 403, async json() { return { error: 'admins only' }; } };
    }
    return { ok: false, status: 502, async json() { throw new Error('not json'); } };
  });

  const ok = await api('POST', '/ok', { a: 1 });
  assert.deepEqual(ok, { hello: 'world' });
  assert.equal(calls[0][0], '/api/ok');
  assert.equal(calls[0][1].cache, 'no-store');
  assert.equal(calls[0][1].headers['Content-Type'], 'application/json');
  assert.equal(calls[0][1].body, '{"a":1}');

  await assert.rejects(() => api('GET', '/err-msg'), err => err.message === 'admins only' && err.status === 403);
  await assert.rejects(() => api('GET', '/err-bad-json'), err => err.message === 'HTTP 502' && err.status === 502);
});

test('buildDashboardURL validates strict admin-<12-base32> hosts and pen zones', () => {
  const validHost = 'admin-k7m3x5p2q4w6';
  assert.equal(buildDashboardURL(validHost, 'demo.pens.example.com'), 'https://admin-k7m3x5p2q4w6.pens.example.com/');
  assert.equal(buildDashboardURL(validHost, 'alpha.pens.staging.example.com'), 'https://admin-k7m3x5p2q4w6.pens.staging.example.com/');
  assert.equal(buildDashboardURL(validHost, 'demo.pens.example.com.'), 'https://admin-k7m3x5p2q4w6.pens.example.com/');
  assert.equal(isValidDashboardHost(validHost), true);
  assert.equal(pensParentZone('demo.pens.example.com'), 'pens.example.com');
  assert.equal(pensParentZone('example.com'), '');
  assert.equal(isValidHostname('demo.pens.example.com'), true);
  assert.equal(isValidHostname('127.0.0.1'), false);
  assert.equal(isValidHostname('0x7f.0.0.1'), false);
  assert.equal(isValidHostname('127.1'), false);
  assert.equal(isValidHttpsURL('https://billing.example.com/renew/abc'), true);
  for (const badUrl of [
    'javascript:alert(1)',
    'http://billing.example.com/#renew=abc',
    'https://127.0.0.1/#renew=abc',
    'https://[::1]/#renew=abc',
    'https://169.254.169.254/latest',
    'https://0x7f.0.0.1/#renew=abc',
    'https://127.1/#renew=abc',
    'https://localhost/#renew=abc',
    'https:evil.example.com/#renew=abc',
    'https:\\\\evil.example.com/#renew=abc',
    'https://@billing.example.com/#renew=abc',
    'https://user:pass@billing.example.com/#renew=abc',
    ' https://billing.example.com/#renew=abc',
    'https://billing.example.com/\r\nfoo',
    'https://billing.example.com/\u202eevil',
  ]) {
    assert.equal(isValidHttpsURL(badUrl), false, `expected URL rejection for ${JSON.stringify(badUrl)}`);
  }

  // Reject non-admin labels, uppercase, non-base32 digits (0,1,8,9), wrong lengths, dots, whitespace, non-strings.
  for (const badHost of [
    '', null, undefined, 123,
    'alice', 'my.alice',
    'ADMIN-k7m3x5p2q4w6', 'admin-K7M3X5P2Q4W6',
    'admin-k7m3x9p2q4w8', // 8 and 9 are invalid RFC 4648 base32 chars
    'admin-0123456789ab', // 0 and 1 are invalid base32 chars
    'admin-k7m3x5p2q4w',  // 11 chars (too short)
    'admin-k7m3x5p2q4w6a', // 13 chars (too long)
    'admin-k7m3x5p2q4w6.pens.example.com', // full FQDN instead of label
    ' admin-k7m3x5p2q4w6', 'admin-k7m3x5p2q4w6 ',
    'admin-k7m3x5p2q4w6/evil', 'admin-k7m3x5p2q4w6?x=1',
  ]) {
    assert.equal(isValidDashboardHost(badHost), false, `expected host rejection for ${JSON.stringify(badHost)}`);
    assert.equal(
      buildDashboardURL(badHost, 'demo.pens.example.com'),
      '',
      `expected URL rejection for dashboard host ${JSON.stringify(badHost)}`,
    );
  }

  // Reject invalid zones, zones whose parent has < 2 labels, or overlong combined hostnames.
  for (const badZone of [
    '', null, undefined,
    'singlelabel',
    'example.com', // stripping first label leaves only "com" (< 2 labels)
    'demo.pens.example.com/path',
    'https://demo.pens.example.com',
    'demo..example.com',
    '-bad.example.com',
    ' demo.pens.example.com',
    'javascript:alert(1)',
    'a.'.repeat(120) + 'example.com',
  ]) {
    assert.equal(
      buildDashboardURL(validHost, badZone),
      '',
      `expected rejection for zone ${JSON.stringify(badZone)}`,
    );
  }
});

test('renderDirectory renders listed and private shares read-only, filters unlisted consoles, rejects unsafe names, and handles Copy URL', async () => {
  const { byId, doc } = makeFakeDoc(['sites', 'sites-err', 'sites-empty', 'directory', 'copy-toast']);
  byId['copy-toast'].hidden = true;
  let copied = '';
  const clipboard = { writeText: async text => { copied = text; } };
  const now = Date.UTC(2026, 10, 26, 12, 0, 0);

  const sites = [
    {
      name: 'photos.demo.pens.example.com',
      short_name: 'photos',
      member: 'alice',
      note: 'Family photos',
      online: true,
      can_manage: true,
      remove_device_id: 42,
    },
    {
      name: 'k7x9m2p4q8r1.demo.pens.example.com',
      short_name: 'k7x9m2p4q8r1',
      member: 'bob',
      note: 'Private calendar <script>alert(1)</script>',
      private: true,
      unlisted: false,
      online: false,
      last_seen: new Date(now - 5 * 60_000).toISOString(),
      can_manage: true,
    },
    {
      // Unlisted machine console MUST be filtered out on home.<pen>.
      name: 'm3p8q2w5r7t1.demo.pens.example.com',
      short_name: 'm3p8q2w5r7t1',
      member: 'alice',
      note: 'Workshop server',
      private: true,
      unlisted: true,
      online: true,
      can_manage: true,
      remove_device_id: 99,
    },
    {
      // Unsafe / non-hostname entries MUST be rejected.
      name: 'javascript:alert(1)',
      member: 'mallory',
      note: 'XSS attempt',
    },
    {
      name: 'evil.example.com/phish?x=1',
      member: 'mallory',
      note: 'Path injection',
    },
    {
      name: 'singlelabel',
      member: 'mallory',
    },
    {
      // IPv4 literal, off-zone host, and home.<zone> MUST be rejected when zone is supplied.
      name: '127.0.0.1',
      member: 'mallory',
    },
    {
      name: 'phish.other.example.net',
      private: true,
      note: 'Fake Photos',
      member: 'mallory',
    },
    {
      name: 'home.demo.pens.example.com',
      member: 'mallory',
    },
  ];

  const count = renderDirectory(doc, sites, { clipboard, nowMs: now, zone: 'demo.pens.example.com' });
  assert.equal(count, 2);
  assert.equal(byId['sites-empty'].hidden, true);
  assert.equal(byId.directory.children.length, 2);

  // 1. Standard listed share: hostname link, note, online badge, run by, Copy URL ONLY (zero edit/rename/remove).
  const item0 = byId.directory.children[0];
  const link0 = findByTag(item0, 'a');
  assert.equal(link0.href, 'https://photos.demo.pens.example.com');
  assert.equal(link0.textContent, 'photos.demo.pens.example.com');
  assert.equal(link0.rel, 'noopener noreferrer');
  assert.equal(item0.querySelector('.site-note').textContent, 'Family photos');
  assert.equal(collectText(item0.querySelector('.presence')).trim(), 'online');
  assert.equal(item0.querySelector('.site-owner').textContent, 'run by alice');
  assert.deepEqual(findAllButtons(item0).map(b => b.textContent), ['Copy URL']);

  // Copy URL writes https:// URL, flashes button, and triggers toast.
  const copy0 = findButton(item0, 'Copy URL');
  await copy0.onclick();
  assert.equal(copied, 'https://photos.demo.pens.example.com');
  assert.equal(copy0.textContent, 'Copied');
  assert.equal(byId['copy-toast'].hidden, false);
  assert.equal(byId['copy-toast'].textContent, 'Copied to clipboard');

  // 2. Private listed share with note: friendly text label + subtle host subtitle + offline presence.
  const item1 = byId.directory.children[1];
  const link1 = findByTag(item1, 'a');
  assert.equal(link1.href, 'https://k7x9m2p4q8r1.demo.pens.example.com');
  assert.equal(link1.className, 'site-link site-link-label');
  assert.equal(link1.textContent, 'Private calendar <script>alert(1)</script>');
  assert.equal(item1.querySelector('.site-host').textContent, 'k7x9m2p4q8r1.demo.pens.example.com');
  assert.match(collectText(item1.querySelector('.presence')), /offline · 5m ago/);
  assert.deepEqual(findAllButtons(item1).map(b => b.textContent), ['Copy URL']);

  // 3. Directory containing only unlisted consoles shows #sites-empty cleanly.
  const onlyUnlistedCount = renderDirectory(doc, [
    { name: 'm3p8q2w5r7t1.demo.pens.example.com', member: 'alice', unlisted: true },
  ], { clipboard, nowMs: now });
  assert.equal(onlyUnlistedCount, 0);
  assert.equal(byId.directory.children.length, 0);
  assert.equal(byId['sites-empty'].hidden, false);
});

test('renderDirectory separates parent shares from sub-pen panels, hides parent empty state when only sub-pens have shares, and rejects spoofed subpen scopes', async () => {
  const { byId, doc } = makeFakeDoc(['sites', 'sites-err', 'sites-empty', 'directory', 'subpen-sections', 'copy-toast']);
  byId['copy-toast'].hidden = true;
  byId['subpen-sections'].hidden = true;
  let copied = '';
  const clipboard = { writeText: async text => { copied = text; } };
  const now = Date.UTC(2026, 10, 26, 12, 0, 0);
  const zone = 'demo.pens.example.com';

  // 1. Mixed parent + 2 sub-pens + 1 spoofed sub-pen entry (hostname doesn't end with .<subpen>.<zone>).
  const mixed = [
    { name: `photos.${zone}`, member: 'alice', note: 'Everyone photos', online: true },
    { name: `cams.house-ops.${zone}`, member: 'alice', note: 'Front door', subpen: 'house-ops', subpen_name: 'House Ops', online: true },
    { name: `board.house-ops.${zone}`, member: 'bob', note: 'Chores', subpen: 'house-ops', subpen_name: 'House Ops', online: false, last_seen: new Date(now - 120_000).toISOString() },
    { name: `ledger.finance.${zone}`, member: 'carol', note: 'Budgets', subpen: 'finance', online: true },
    { name: `spoof.${zone}`, member: 'mallory', subpen: 'house-ops', subpen_name: 'House Ops', online: true },
  ];

  const mixedCount = renderDirectory(doc, mixed, { clipboard, nowMs: now, zone });
  assert.equal(mixedCount, 4, 'spoofed subpen entry must be rejected');
  assert.equal(byId.sites.hidden, false);
  assert.equal(byId['sites-empty'].hidden, true);
  assert.equal(byId.directory.children.length, 1, 'ul#directory must contain ONLY parent-pen shares');
  assert.match(collectText(byId.directory), /photos\.demo\.pens\.example\.com/);
  assert.doesNotMatch(collectText(byId.directory), /house-ops|finance/);

  assert.equal(byId['subpen-sections'].hidden, false);
  assert.equal(byId['subpen-sections'].children.length, 2, 'must render one panel per sub-pen');

  // Sorted alphabetically by display name: finance, House Ops
  const sec0 = byId['subpen-sections'].children[0];
  const sec1 = byId['subpen-sections'].children[1];
  assert.equal(sec0.className, 'panel subpen-panel');
  assert.match(collectText(sec0), /finance/);
  assert.match(collectText(sec0), /ledger\.finance\.demo\.pens\.example\.com/);
  assert.equal(sec1.className, 'panel subpen-panel');
  assert.match(collectText(sec1), /House Ops/);
  assert.match(collectText(sec1), /house-ops/);
  assert.match(collectText(sec1), /cams\.house-ops\.demo\.pens\.example\.com/);
  assert.match(collectText(sec1), /board\.house-ops\.demo\.pens\.example\.com/);

  // Copy URL works on sub-pen cards too.
  const copyBtn = findButton(sec1, 'Copy URL');
  assert.ok(copyBtn);
  await copyBtn.onclick();
  assert.equal(copied, `https://cams.house-ops.${zone}`);

  // 2. Zero parent shares + active sub-pen shares collapses #sites cleanly and hides #sites-empty.
  const subpenOnlyCount = renderDirectory(doc, [
    { name: `cams.house-ops.${zone}`, member: 'alice', subpen: 'house-ops', subpen_name: 'House Ops', online: true },
  ], { clipboard, nowMs: now, zone });
  assert.equal(subpenOnlyCount, 1);
  assert.equal(byId.directory.children.length, 0);
  assert.equal(byId.sites.hidden, true, 'parent #sites panel collapses when only sub-pen shares exist');
  assert.equal(byId['sites-empty'].hidden, true, 'big Nothing shared yet empty state must stay hidden');
  assert.equal(byId['subpen-sections'].hidden, false);
  assert.equal(byId['subpen-sections'].children.length, 1);

  // 3. Zero parent shares AND zero sub-pen shares restores #sites and #sites-empty.
  const emptyCount = renderDirectory(doc, [], { clipboard, nowMs: now, zone });
  assert.equal(emptyCount, 0);
  assert.equal(byId.sites.hidden, false);
  assert.equal(byId['sites-empty'].hidden, false);
  assert.equal(byId['subpen-sections'].hidden, true);
  assert.equal(byId['subpen-sections'].children.length, 0);

  // 4. SP-MED-17: Empty zone with no doc.location fails closed (0 sites rendered — never renders external links!).
  const noZoneCount = renderDirectory(doc, [
    { name: 'evil.example', member: 'mallory', subpen: 'house-ops', online: true },
    { name: `cams.house-ops.${zone}`, member: 'alice', subpen: 'house-ops', online: true },
  ], { clipboard, nowMs: now, zone: '' });
  assert.equal(noZoneCount, 0, 'empty zone without doc.location must fail closed');
  assert.equal(byId.directory.children.length, 0);
  assert.equal(byId['subpen-sections'].children.length, 0);

  // 5. SP-MED-17: Empty zone derives fallback from doc.location.hostname (stripping home.) and enforces strict single non-punycode label & reserved slug list!
  doc.location = { hostname: `home.${zone}` };
  const fallbackCount = renderDirectory(doc, [
    { name: 'evil.example', member: 'mallory', subpen: 'house-ops', online: true },
    { name: `a.b.house-ops.${zone}`, member: 'mallory', subpen: 'house-ops', online: true },
    { name: `xn--evil.house-ops.${zone}`, member: 'mallory', subpen: 'house-ops', online: true },
    { name: `app.home.${zone}`, member: 'mallory', subpen: 'home', online: true },
    { name: `app.hogman.${zone}`, member: 'mallory', subpen: 'hogman', online: true },
    { name: `app.hog.${zone}`, member: 'mallory', subpen: 'hog', online: true },
    { name: `app.pen.${zone}`, member: 'mallory', subpen: 'pen', online: true },
    { name: `app.admin-1.${zone}`, member: 'mallory', subpen: 'admin-1', online: true },
    { name: `app.ns1.${zone}`, member: 'mallory', subpen: 'ns1', online: true },
    { name: `cams.house-ops.${zone}`, member: 'alice', subpen: 'house-ops', subpen_name: 'House Ops', online: true },
  ], { clipboard, nowMs: now, zone: '' });
  assert.equal(fallbackCount, 1, 'only valid single non-punycode label under valid non-reserved subpen slug may render');
  assert.equal(byId['subpen-sections'].children.length, 1);
  assert.match(collectText(byId['subpen-sections']), /cams\.house-ops\.demo\.pens\.example\.com/);

  // 6. R2-5 / SP-MED-17: Authoritative doc.location.hostname rejects conflicting rawZone / me.zone (fail closed -> 0 links!).
  doc.location = { hostname: 'home.mypen.pens.hogman.app' };
  const mismatchCount = renderDirectory(doc, [
    { name: 'phish.evil.example', member: 'mallory', online: true },
    { name: 'app.mypen.pens.hogman.app', member: 'alice', online: true },
  ], { clipboard, nowMs: now, zone: 'evil.example' });
  assert.equal(mismatchCount, 0, 'mismatched zone against authoritative home.<locZone> must fail closed');
  assert.equal(byId.directory.children.length, 0);
  assert.equal(byId['subpen-sections'].children.length, 0);
});

test('R2-5 / SP-MED-17: initPortal rejects compromised me.zone="evil.example" when hosted at home.mypen.pens.hogman.app', async () => {
  const ids = [
    'hello', 'whoami', 'open-dashboard-link', 'billing-banner',
    'sites', 'sites-title', 'sites-empty', 'sites-empty-hint', 'sites-empty-dashboard', 'sites-empty-suffix',
    'directory', 'subpen-sections', 'sites-err', 'brand-name', 'brand-tag', 'status-pill-text', 'foot-links', 'foot-tagline',
  ];

  for (const mode of ['doc.location', 'win.location']) {
    const { byId, doc } = makeFakeDoc(ids);
    const zoneEl = new FakeNode('span');
    doc.querySelectorAll = sel => (sel === '.zone' ? [zoneEl] : []);
    byId['open-dashboard-link'].hidden = true;
    byId['sites-empty-dashboard'].hidden = true;
    byId['sites-empty-hint'].hidden = true;

    const win = { addEventListener() {}, removeEventListener() {} };
    if (mode === 'doc.location') {
      doc.location = { hostname: 'home.mypen.pens.hogman.app' };
    } else {
      win.location = { hostname: 'home.mypen.pens.hogman.app' };
    }

    const portal = initPortal({
      doc,
      win,
      setTimeoutFn: () => 1,
      clearTimeoutFn() {},
      fetchFn: async url => {
        if (url === '/api/me') {
          return {
            ok: true,
            status: 200,
            async json() {
              return {
                zone: 'evil.example',
                dashboard_host: 'admin-k7m3x5p2q4w6',
                member: { id: 1, handle: 'alice' },
                this_device: { id: 1, name: 'macbook' },
              };
            },
          };
        }
        return {
          ok: true,
          status: 200,
          async json() {
            return [
              { name: 'login.evil.example', member: 'mallory', note: 'Phishing', online: true },
              { name: 'docs.eng.evil.example', member: 'mallory', subpen: 'eng', online: true },
              { name: 'photos.mypen.pens.hogman.app', member: 'alice', online: true },
            ];
          },
        };
      },
      clipboard: { writeText: async () => {} },
      navigate: () => {},
    });

    await portal.load();
    assert.equal(byId.directory.children.length, 0, `${mode}: must render 0 directory links on mismatched me.zone`);
    assert.equal(byId['subpen-sections'].children.length, 0, `${mode}: must render 0 sub-pen links on mismatched me.zone`);
    assert.equal(collectText(byId.directory).includes('evil.example'), false);
    assert.equal(collectText(byId['subpen-sections']).includes('evil.example'), false);
    assert.equal(zoneEl.textContent, '', `${mode}: must not overwrite .zone with evil.example`);
    assert.equal(byId['open-dashboard-link'].hidden, true, `${mode}: must hide dashboard link on mismatched me.zone`);
    portal.destroy();
  }
});

test('renderBillingBanner handles grace, renew_only, active states and validates renewal HTTPS URL', async () => {
  const { doc, byId } = makeFakeDoc(['billing-banner']);
  const navigated = [];
  const apiCalls = [];
  let mode = 'ok';
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    if (mode === 'ok') return { url: 'https://billing.example.com/renew/abc' };
    if (mode === 'bad-url') return { url: 'javascript:alert(1)' };
    throw new Error('billing service unavailable');
  };

  // Active billing keeps banner hidden.
  renderBillingBanner({ doc, api, navigate: url => navigated.push(url) }, { is_admin: true }, { state: 'active' });
  assert.equal(byId['billing-banner'].hidden, true);

  // Grace period for non-admin shows countdown without Renew now button.
  renderBillingBanner(
    { doc, api, navigate: url => navigated.push(url), now: () => Date.UTC(2026, 10, 26, 12, 0, 0) },
    { is_admin: false },
    { state: 'grace', can_renew: false, grace_until: '2026-12-01T12:00:00Z' },
  );
  assert.equal(byId['billing-banner'].hidden, false);
  assert.match(collectText(byId['billing-banner']), /Renewal needed:.*5 days left/);
  assert.equal(findButton(byId['billing-banner'], 'Renew now'), null);

  // Grace period for admin with can_renew shows Renew now button.
  renderBillingBanner(
    { doc, api, navigate: url => navigated.push(url), now: () => Date.UTC(2026, 10, 26, 12, 0, 0) },
    { is_admin: true },
    { state: 'grace', can_renew: true, grace_until: '2026-12-01T12:00:00Z' },
  );
  assert.equal(byId['billing-banner'].hidden, false);
  assert.ok(findButton(byId['billing-banner'], 'Renew now'));

  // renew_only shows wake countdown, calls POST /billing/renew-token, keeps button disabled during navigation, rejects bad URLs.
  renderBillingBanner(
    { doc, api, navigate: url => navigated.push(url), now: () => Date.UTC(2026, 10, 26, 12, 0, 0) },
    { is_admin: true },
    { state: 'renew_only', can_renew: true, wake_until: '2026-11-26T12:20:00Z' },
  );
  assert.equal(byId['billing-banner'].hidden, false);
  assert.match(collectText(byId['billing-banner']), /Woken for renewal:.*12:20 UTC \(20 min left\)/);
  const renewBtn = findButton(byId['billing-banner'], 'Renew now');
  assert.ok(renewBtn);

  await renewBtn.onclick();
  assert.deepEqual(apiCalls[0], { method: 'POST', path: '/billing/renew-token', body: {} });
  assert.deepEqual(navigated, ['https://billing.example.com/renew/abc']);
  assert.equal(renewBtn.disabled, true, 'Renew now must remain disabled during navigation');

  mode = 'err';
  renewBtn.disabled = false;
  await renewBtn.onclick();
  assert.equal(renewBtn.disabled, false);
  const errP = byId['billing-banner'].children[1];
  assert.equal(errP.hidden, false);
  assert.equal(errP.textContent, 'billing service unavailable');

  mode = 'bad-url';
  await renewBtn.onclick();
  assert.equal(renewBtn.disabled, false);
  assert.equal(errP.hidden, false);
  assert.match(errP.textContent, /not returned/i);
});

test('applyWorkTheme updates Work title, favicon, badge, work-theme class, and Network copy', () => {
  const { byId, doc } = makeFakeDoc([
    'brand-link', 'brand-name', 'brand-tag', 'status-pill-text',
    'sites-title', 'sites-empty-suffix', 'foot-links', 'foot-tagline',
  ]);
  byId['brand-tag'].hidden = true;
  const metaNode = new FakeNode('meta');
  const iconLink = new FakeNode('link');
  iconLink.setAttribute('sizes', '32x32');
  const zoneNode = new FakeNode('span');
  doc.querySelector = sel => (sel === 'meta[name="theme-color"]' ? metaNode : null);
  doc.querySelectorAll = sel => {
    if (sel === 'link[rel="icon"]') return [iconLink];
    if (sel === '.zone') return [zoneNode];
    return [];
  };

  applyWorkTheme(doc);
  assert.equal(doc.documentElement.dataset.theme, 'work');
  assert.equal(doc.body.classList.contains('work-theme'), true);
  assert.equal(doc.title, 'Directory · Hogman for Work');
  assert.equal(metaNode.getAttribute('content'), '#14181f');
  assert.equal(iconLink.getAttribute('href'), '/work-favicon.svg');
  assert.equal(iconLink.getAttribute('type'), 'image/svg+xml');
  assert.equal(iconLink.getAttribute('sizes'), null);
  assert.equal(byId['brand-name'].textContent, 'Hogman');
  assert.equal(byId['brand-tag'].hidden, false);
  assert.equal(byId['sites-title'].textContent, 'Shared in this network');
  assert.equal(zoneNode.getAttribute('aria-label'), 'Network domain');
  assert.match(byId['foot-tagline'].textContent, /Hogman for Work/);
  assert.ok(byId['foot-links'].children.some(c => c.href === 'https://work.hogman.network/docs/'));
});

test('initPortal loads /api/me + /api/directory, populates dashboard link, ignores URL hashes, and handles Work theme + renew_only', async () => {
  const ids = [
    'hello', 'whoami', 'open-dashboard-link', 'billing-banner',
    'sites', 'sites-title', 'sites-empty', 'sites-empty-hint', 'sites-empty-dashboard', 'sites-empty-suffix',
    'directory', 'sites-err', 'brand-name', 'brand-tag', 'status-pill-text', 'foot-links', 'foot-tagline',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  const zoneEl = new FakeNode('span');
  doc.querySelectorAll = sel => (sel === '.zone' ? [zoneEl] : []);
  byId['open-dashboard-link'].hidden = true;
  byId['sites-empty-dashboard'].hidden = true;
  byId['sites-empty-hint'].hidden = true;

  const secretHash = '#k=super-secret-token-xyz&d=device-secret';
  const fetched = [];
  const portal = initPortal({
    doc,
    win: { addEventListener() {}, removeEventListener() {} },
    loc: { hash: secretHash },
    setTimeoutFn: () => 1,
    clearTimeoutFn() {},
    fetchFn: async url => {
      fetched.push(url);
      if (url === '/api/me') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              zone: 'demo.pens.example.com',
              dashboard_host: 'admin-k7m3x5p2q4w6',
              member: { id: 1, handle: 'alice' },
              this_device: { id: 1, name: 'macbook' },
              network: { theme: 'work' },
              billing: { state: 'active' },
            };
          },
        };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return [
            { name: 'wiki.demo.pens.example.com', member: 'alice', note: 'Team wiki', online: true },
            { name: 'hidden-box.demo.pens.example.com', member: 'alice', unlisted: true, online: true },
          ];
        },
      };
    },
    clipboard: { writeText: async () => {} },
    navigate: () => {},
  });

  await portal.load();
  assert.deepEqual(fetched, ['/api/me', '/api/directory', '/api/port-shares']);
  assert.equal(doc.documentElement.dataset.theme, 'work');
  assert.equal(doc.body.classList.contains('work-theme'), true);
  assert.equal(zoneEl.textContent, 'demo.pens.example.com');
  assert.equal(byId.whoami.textContent, 'alice · macbook');
  assert.equal(byId['open-dashboard-link'].hidden, false);
  assert.equal(byId['open-dashboard-link'].href, 'https://admin-k7m3x5p2q4w6.pens.example.com/');
  assert.equal(byId['sites-empty-dashboard'].href, 'https://admin-k7m3x5p2q4w6.pens.example.com/');
  assert.equal(byId.directory.children.length, 1);

  // Secret URL hash must never appear anywhere in the DOM.
  const allDomText = Object.values(byId).map(collectText).join(' ');
  assert.equal(allDomText.includes('super-secret-token'), false);
  assert.equal(allDomText.includes('device-secret'), false);
  portal.destroy();

  // Missing or invalid dashboard_host (e.g. mobile devices) hides dashboard link; top-level me.theme === 'work' also applies Work theme.
  const dom2 = makeFakeDoc(ids);
  dom2.byId['open-dashboard-link'].hidden = true;
  const portal2 = initPortal({
    doc: dom2.doc,
    win: { addEventListener() {}, removeEventListener() {} },
    setTimeoutFn: () => 1,
    clearTimeoutFn() {},
    fetchFn: async url => {
      if (url === '/api/me') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              zone: 'demo.pens.example.com',
              member: { id: 1, handle: 'alice' },
              theme: 'work',
            };
          },
        };
      }
      return { ok: true, status: 200, async json() { return []; } };
    },
  });
  await portal2.load();
  assert.equal(dom2.doc.documentElement.dataset.theme, 'work');
  assert.equal(dom2.byId['open-dashboard-link'].hidden, true);
  assert.equal(dom2.byId['open-dashboard-link'].href, undefined);
  assert.equal(dom2.byId['sites-empty-dashboard'].hidden, true);
  assert.equal(dom2.byId['sites-empty-hint'].hidden, true);
  portal2.destroy();

  // renew_only state hides directory and dashboard link (even when dashboard_host is set) and does not poll /api/directory.
  const dom3 = makeFakeDoc(ids);
  const fetched3 = [];
  const portal3 = initPortal({
    doc: dom3.doc,
    win: { addEventListener() {}, removeEventListener() {} },
    setTimeoutFn: () => { throw new Error('must not schedule refresh in renew_only'); },
    clearTimeoutFn() {},
    fetchFn: async url => {
      fetched3.push(url);
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            zone: 'demo.pens.example.com',
            dashboard_host: 'admin-k7m3x5p2q4w6',
            member: { id: 1, handle: 'alice' },
            billing: { state: 'renew_only', can_renew: true, wake_until: '2026-11-26T12:20:00Z' },
          };
        },
      };
    },
  });
  await portal3.load();
  assert.deepEqual(fetched3, ['/api/me']);
  assert.equal(dom3.byId['billing-banner'].hidden, false);
  assert.equal(dom3.byId.sites.hidden, true);
  assert.equal(dom3.byId['open-dashboard-link'].hidden, true);
  portal3.destroy();
});

test('initPortal auto-refreshes /api/directory every 15s, pauses when hidden, refreshes on visibilitychange, and backs off on failures', async () => {
  const docListeners = new Map();
  const winListeners = new Map();
  const { byId, doc } = makeFakeDoc([
    'hello', 'whoami', 'open-dashboard-link', 'billing-banner',
    'sites', 'sites-empty', 'sites-empty-hint', 'sites-empty-dashboard', 'directory', 'sites-err',
  ]);
  doc.addEventListener = (ev, fn) => docListeners.set(ev, fn);
  doc.removeEventListener = ev => docListeners.delete(ev);
  const win = {
    addEventListener: (ev, fn) => winListeners.set(ev, fn),
    removeEventListener: ev => winListeners.delete(ev),
  };

  let now = 10000;
  let nextTimerId = 1;
  const timers = new Map();
  const scheduledDelays = [];
  let dirRenderCount = 0;
  const origReplace = byId.directory.replaceChildren.bind(byId.directory);
  byId.directory.replaceChildren = (...args) => {
    dirRenderCount++;
    return origReplace(...args);
  };

  let sitesResp = [{ name: 'blog.demo.pens.example.com', member: 'alice', online: true }];
  let dirFail = null;
  const fetches = [];
  const portal = initPortal({
    doc,
    win,
    fetchFn: async url => {
      fetches.push(url);
      if (url === '/api/me') {
        return {
          ok: true,
          status: 200,
          async json() {
            return { zone: 'demo.pens.example.com', member: { id: 1, handle: 'alice' }, this_device: { name: 'mac' } };
          },
        };
      }
      if (dirFail) {
        return { ok: false, status: dirFail.status, async json() { return { error: dirFail.msg }; } };
      }
      return { ok: true, status: 200, async json() { return sitesResp; } };
    },
    clipboard: { writeText: async () => {} },
    navigate: () => {},
    setTimeoutFn: (fn, ms) => {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      scheduledDelays.push(ms);
      return id;
    },
    clearTimeoutFn: id => { timers.delete(id); },
    nowFn: () => now,
    autoRefreshIntervalMs: 15000,
    autoRefreshMaxIntervalMs: 120000,
    autoRefreshMinGapMs: 2000,
  });

  const runNextTimer = async () => {
    assert.equal(timers.size, 1, 'expected exactly one scheduled refresh timer');
    const [[id, entry]] = [...timers.entries()];
    timers.delete(id);
    await entry.fn();
  };

  await portal.load();
  assert.equal(dirRenderCount, 1);
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 15000);

  // Unchanged response does not re-render #directory and reschedules at 15s.
  now += 15000;
  await runNextTimer();
  assert.equal(dirRenderCount, 1);
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 15000);

  // Hiding document cancels pending timer and pauses polling.
  doc.hidden = true;
  doc.visibilityState = 'hidden';
  docListeners.get('visibilitychange')();
  assert.equal(timers.size, 0, 'hidden document must pause auto-refresh timer');

  // Returning visible after gap refreshes immediately and renders new share.
  sitesResp = [
    ...sitesResp,
    { name: 'photos.demo.pens.example.com', member: 'alice', online: true },
  ];
  now += 5000;
  doc.hidden = false;
  doc.visibilityState = 'visible';
  docListeners.get('visibilitychange')();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(byId.directory.children.length, 2);
  assert.equal(dirRenderCount, 2);
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 15000);

  // Consecutive transient failures back off exponentially (30s -> 60s -> 120s) and show error after 2 failures.
  dirFail = { status: 502, msg: 'upstream temporarily unavailable' };
  now += 15000;
  await runNextTimer();
  assert.equal(byId['sites-err'].hidden, true, 'single transient failure stays quiet');
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 30000);

  now += 30000;
  await runNextTimer();
  assert.equal(byId['sites-err'].hidden, false, 'second consecutive failure surfaces error');
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 60000);

  now += 60000;
  await runNextTimer();
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 120000);

  // Recovery clears error and resets interval back to 15s.
  dirFail = null;
  now += 120000;
  await runNextTimer();
  assert.equal(byId['sites-err'].hidden, true);
  assert.equal(scheduledDelays[scheduledDelays.length - 1], 15000);

  // 401/403 stops polling permanently.
  dirFail = { status: 403, msg: 'device removed' };
  now += 15000;
  await runNextTimer();
  assert.equal(timers.size, 0);
  assert.match(byId.whoami.textContent, /Access ended: device removed/);
  assert.equal(docListeners.size, 0);
  assert.equal(winListeners.size, 0);
});

test('relativeTime, formatUTCDate, formatUTCTime, and copyToClipboard work cleanly', async () => {
  const now = Date.UTC(2026, 10, 26, 12, 0, 0);
  assert.equal(relativeTime('', now), '');
  assert.equal(relativeTime('not-a-date', now), '');
  assert.equal(relativeTime(new Date(now - 15_000).toISOString(), now), 'just now');
  assert.equal(relativeTime(new Date(now - 5 * 60_000).toISOString(), now), '5m ago');
  assert.equal(relativeTime(new Date(now - 3 * 3600_000).toISOString(), now), '3h ago');
  assert.equal(relativeTime(new Date(now - 4 * 86400_000).toISOString(), now), '4d ago');

  assert.equal(formatUTCDate('2026-11-05T09:07:00Z'), '2026-11-05');
  assert.equal(formatUTCTime('2026-11-05T09:07:00Z'), '09:07');
  assert.equal(formatUTCDate(new Date(Date.UTC(2026, 0, 2, 3, 4))), '2026-01-02');
  assert.equal(formatUTCTime(new Date(Date.UTC(2026, 0, 2, 3, 4))), '03:04');
  assert.equal(formatUTCDate('not-a-date'), '');
  assert.equal(formatUTCTime(''), '');

  const { byId } = makeFakeDoc(['copy-toast', 'b1']);
  byId['copy-toast'].hidden = true;
  byId.b1.textContent = 'Copy URL';
  const timers = [];
  const opts = {
    setTimer: fn => { timers.push(fn); return timers.length; },
    clearTimer() {},
  };
  let copied = '';
  assert.equal(await copyToClipboard('https://blog.demo.pens.example.com', byId.b1, { writeText: async t => { copied = t; } }, opts), true);
  assert.equal(copied, 'https://blog.demo.pens.example.com');
  assert.equal(byId.b1.textContent, 'Copied');
  assert.equal(byId['copy-toast'].hidden, false);
  for (const fn of timers) fn();
  assert.equal(byId.b1.textContent, 'Copy URL');
  assert.equal(byId['copy-toast'].hidden, true);
});

test('static parity, CSP hygiene, deleted admin files, and ESM syntax checks pass for core/portal', () => {
  // 1. Shared CSS and icon assets stay byte-for-byte identical to core/join-page/.
  const syncedPairs = [
    ['../../join-page/tokens.css', '../../portal/tokens.css'],
    ['../../join-page/base.css', '../../portal/base.css'],
    ['../../join-page/hogman-32.png', '../../portal/hogman-32.png'],
    ['../../join-page/hogman-48.png', '../../portal/hogman-48.png'],
    ['../../join-page/hogman-icon.webp', '../../portal/hogman-icon.webp'],
    ['../../join-page/work-favicon.svg', '../../portal/work-favicon.svg'],
    ['../../join-page/hogman-32.png', '../../../browser-ext/src/shared/icons/hogman-32.png'],
    ['../../join-page/hogman-48.png', '../../../browser-ext/src/shared/icons/hogman-48.png'],
  ];
  for (const [srcRel, dstRel] of syncedPairs) {
    const a = fs.readFileSync(new URL(srcRel, import.meta.url));
    const b = fs.readFileSync(new URL(dstRel, import.meta.url));
    assert.equal(Buffer.compare(a, b), 0, `${dstRel} must stay byte-for-byte identical to ${srcRel}`);
  }

  // 2. Deleted admin modules and stylesheets must not exist.
  for (const removedRel of [
    '../../portal/js/audit.js',
    '../../portal/js/connect_commands.js',
    '../../portal/js/devices.js',
    '../../portal/js/herd.js',
    '../../portal/js/host_builder.js',
    '../../portal/js/invites.js',
    '../../portal/js/pen_code.js',
    '../../portal/js/share_commands.js',
    '../../portal/css/host-builder.css',
    '../../portal/css/sections.css',
  ]) {
    assert.equal(fs.existsSync(new URL(removedRel, import.meta.url)), false, `${removedRel} must be deleted`);
  }

  // 3. Strict CSP hygiene and removed admin view guards on core/portal/index.html.
  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /\sstyle\s*=/i, 'index.html must not contain inline style attributes');
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, 'index.html must not contain inline scripts');
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'index.html must not contain inline on* event handlers');
  assert.doesNotMatch(html, /javascript:/i, 'index.html must not contain javascript: URLs');
  assert.doesNotMatch(html, /\bmaxlength\b/i, 'index.html must not use maxlength');
  assert.match(html, /id="open-dashboard-link"[^>]*\bhidden\b/);
  assert.match(html, /id="billing-banner"[^>]*\bhidden\b/);
  assert.match(html, /id="sites"/);
  assert.match(html, /id="directory"/);
  assert.match(html, /id="port-shares"[^>]*\bhidden\b/);
  assert.match(html, /id="port-shares-grid"/);
  assert.match(html, /id="subpen-sections"/);
  assert.match(html, /id="copy-toast"[^>]*role="status"[^>]*aria-live="polite"[^>]*hidden/);

  for (const removedId of [
    'view-devices', 'view-members', 'view-activity', 'view-settings', 'view-sites',
    'host-builder', 'host', 'sidebar', 'nav-toggle', 'nav-members', 'nav-devices',
    'nav-activity', 'nav-settings', 'pen-delete', 'add-personal', 'invite-card', 'pen-code-card',
  ]) {
    assert.doesNotMatch(html, new RegExp(`id="${removedId}"`), `removed admin element #${removedId} must not exist in index.html`);
  }

  // 4. Every JS file in core/portal/ avoids innerHTML/maxlength and passes `node --input-type=module --check`.
  const portalRoot = new URL('../../portal/', import.meta.url);
  const walk = dirURL => {
    const out = [];
    for (const ent of fs.readdirSync(dirURL, { withFileTypes: true })) {
      const child = new URL(ent.name + (ent.isDirectory() ? '/' : ''), dirURL);
      if (ent.isDirectory()) out.push(...walk(child));
      else if (/\.js$/i.test(ent.name)) out.push(child);
    }
    return out;
  };
  const jsFiles = walk(portalRoot);
  assert.equal(jsFiles.length, 6, 'expected exactly 6 focused JS files in core/portal/');
  for (const f of jsFiles) {
    const src = fs.readFileSync(f, 'utf8');
    assert.doesNotMatch(src, /\b(innerHTML|outerHTML|insertAdjacentHTML)\b/, `${f.pathname} must not use innerHTML`);
    assert.doesNotMatch(src, /\bmaxlength\b/i, `${f.pathname} must not use maxlength`);
    assert.doesNotMatch(src, /\b(localhost|127\.0\.0\.1)\b/i, `${f.pathname} must remain strictly read-only with zero localhost references`);
    execFileSync(process.execPath, ['--input-type=module', '--check'], { input: src, stdio: ['pipe', 'pipe', 'pipe'] });
  }
});

test('portal renders read-only Games & Ports cards for parent pen and sub-pens, copies hogman tunnel command, links to Dashboard, and rejects invalid entries', async () => {
  const ids = [
    'hello', 'whoami', 'open-dashboard-link', 'billing-banner',
    'sites', 'sites-title', 'sites-empty', 'sites-empty-hint', 'sites-empty-dashboard', 'sites-empty-suffix',
    'directory', 'port-shares', 'port-shares-grid', 'subpen-sections', 'sites-err', 'copy-toast',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  byId['copy-toast'].hidden = true;
  byId['port-shares'].hidden = true;
  byId['subpen-sections'].hidden = true;
  doc.location = { hostname: 'home.demo.pens.example.com' };

  const copied = [];
  const fetched = [];
  const portal = initPortal({
    doc,
    win: { addEventListener() {}, removeEventListener() {} },
    setTimeoutFn: () => 1,
    clearTimeoutFn() {},
    clipboard: { writeText: async text => { copied.push(text); } },
    navigate: () => {},
    fetchFn: async url => {
      fetched.push(url);
      if (url === '/api/me') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              zone: 'demo.pens.example.com',
              dashboard_host: 'admin-k7m3x5p2q4w6',
              member: { id: 1, handle: 'alice' },
              this_device: { id: 1, name: 'macbook' },
              billing: { state: 'active' },
            };
          },
        };
      }
      if (url === '/api/directory') {
        return { ok: true, status: 200, async json() { return []; } };
      }
      if (url === '/api/port-shares') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              port_shares: [
                {
                  id: 10,
                  name: 'valheim',
                  proto: 'udp',
                  ports: [2456, 2457],
                  member_handle: 'alice',
                  note: 'Viking realm',
                  online: true,
                },
                {
                  id: 11,
                  name: 'mc-ops',
                  subpen: 'house-ops',
                  subpen_name: 'House Ops',
                  proto: 'tcp',
                  ports: [25565],
                  member_handle: 'bob',
                  note: 'Private survival',
                  online: true,
                },
                // Invalid entries that MUST be rejected fail-closed:
                { name: 'admin-evil', proto: 'tcp', ports: [25565], online: true },
                { name: 'xn--puny', proto: 'tcp', ports: [25565], online: true },
                { name: 'badproto', proto: 'icmp', ports: [25565], online: true },
                { name: 'lowport', proto: 'tcp', ports: [80], online: true },
                { name: 'noncontig', proto: 'udp', ports: [2456, 2458], online: true },
                { name: 'toomany', proto: 'udp', ports: [2456, 2457, 2458, 2459, 2460], online: true },
                { name: 'badsub', subpen: 'home', proto: 'tcp', ports: [25565], online: true },
              ],
            };
          },
        };
      }
      throw new Error(`unexpected portal fetch: ${url}`);
    },
  });

  await portal.load();
  assert.deepEqual(fetched, ['/api/me', '/api/directory', '/api/port-shares']);
  assert.equal(fetched.some(u => /localhost|127\.0\.0\.1/i.test(u)), false, 'portal must never call localhost');

  // Zero web sites + active port shares hides #sites and #sites-empty cleanly.
  assert.equal(byId.sites.hidden, true);
  assert.equal(byId['sites-empty'].hidden, true);
  assert.equal(byId['port-shares'].hidden, false);
  assert.equal(byId['port-shares-grid'].children.length, 1, 'only valid parent port share should render');

  const valheimItem = byId['port-shares-grid'].children[0];
  const valheimText = collectText(valheimItem);
  assert.match(valheimText, /valheim/);
  assert.match(valheimText, /UDP 2456-2457/);
  assert.match(valheimText, /Viking realm/);
  assert.match(valheimText, /online/);
  assert.match(valheimText, /run by alice/);

  const copyValheim = findButton(valheimItem, "Copy 'hogman tunnel valheim'");
  assert.ok(copyValheim);
  await copyValheim.onclick();
  assert.equal(copied[0], 'hogman tunnel valheim --pen demo');

  const dashLink = findByTag(valheimItem, 'a');
  assert.ok(dashLink);
  assert.equal(dashLink.textContent, 'Open in Dashboard \u2192');
  assert.equal(dashLink.href, 'https://admin-k7m3x5p2q4w6.pens.example.com/');
  assert.equal(dashLink.rel, 'noopener noreferrer');

  // Sub-pen with ONLY port shares renders its own panel with Games & Ports cards.
  assert.equal(byId['subpen-sections'].hidden, false);
  assert.equal(byId['subpen-sections'].children.length, 1);
  const spPanel = byId['subpen-sections'].children[0];
  const spText = collectText(spPanel);
  assert.match(spText, /House Ops/);
  assert.match(spText, /Games & Ports/);
  assert.match(spText, /mc-ops/);
  assert.match(spText, /TCP 25565/);

  const copySub = findButton(spPanel, "Copy 'hogman tunnel mc-ops'");
  assert.ok(copySub);
  await copySub.onclick();
  assert.equal(copied[1], 'hogman tunnel mc-ops --subpen house-ops --pen demo');

  // Fail closed when zone is empty (no doc.location): 0 port shares rendered!
  const emptyDoc = makeFakeDoc(['sites', 'sites-empty', 'directory', 'port-shares', 'port-shares-grid', 'subpen-sections']);
  const count = renderDirectory(emptyDoc.doc, [], {
    zone: '',
    portShares: [{ name: 'valheim', proto: 'udp', ports: [2456, 2457], online: true }],
  });
  assert.equal(count, 0);
  assert.equal(emptyDoc.byId['port-shares-grid'].children.length, 0);
  portal.destroy();
});

test('portal renders delegated 2-label parent-pen port shares (mc.bob) and rejects sub-pen 2-label and xn-- names', async () => {
  const { doc, byId } = makeFakeDoc([
    'sites',
    'sites-empty',
    'directory',
    'port-shares',
    'port-shares-grid',
    'subpen-sections',
  ]);
  const copied = [];
  const count = renderDirectory(doc, [], {
    zone: 'demo.pens.example.com',
    clipboard: { writeText: async text => { copied.push(text); } },
    portShares: [
      {
        name: 'mc.bob',
        proto: 'tcp',
        ports: [25565],
        member: 'bob',
        online: true,
      },
      {
        name: 'mc.bob',
        subpen: 'house-ops',
        subpen_name: 'House Ops',
        proto: 'tcp',
        ports: [25566],
        member: 'bob',
        online: true,
      },
      {
        name: 'xn--foo.bob',
        proto: 'tcp',
        ports: [25567],
        member: 'bob',
        online: true,
      },
      {
        name: 'mc.admin-evil',
        proto: 'tcp',
        ports: [25568],
        member: 'bob',
        online: true,
      },
    ],
  });

  assert.equal(count, 1);
  assert.equal(byId['port-shares'].hidden, false);
  assert.equal(byId['port-shares-grid'].children.length, 1);
  const card = byId['port-shares-grid'].children[0];
  const cardText = collectText(card);
  assert.match(cardText, /mc\.bob/);
  assert.doesNotMatch(cardText, /xn--foo\.bob/);
  assert.doesNotMatch(cardText, /mc\.admin-evil/);

  const copyBtn = findButton(card, "Copy 'hogman tunnel mc.bob'");
  assert.ok(copyBtn);
  await copyBtn.onclick();
  assert.equal(copied[0], 'hogman tunnel mc.bob --pen demo');

  // Sub-pen section must remain hidden because mc.bob inside house-ops was rejected.
  assert.equal(byId['subpen-sections'].hidden, true);
  assert.equal(byId['subpen-sections'].children.length, 0);
});
