import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import { createApiClient } from '../../portal/js/api.js';
import { createAuditSection, formatAuditDetail } from '../../portal/js/audit.js';
import { renderBillingBanner, renderPenDelete, renderSettingsPlan } from '../../portal/js/billing.js';
import {
  buildConnectCommands,
  CONNECT_INSTALL_NOTE,
  CONNECT_PENLOCK_NOTE,
  CONNECT_PENLOCK_NOTE_WIN,
} from '../../portal/js/connect_commands.js';
import { createDeviceLinkAdder, createDevicesSection, renderPendingDeviceKeys } from '../../portal/js/devices.js';
import { renderDirectory, renderOverview, UNLISTED_DEFAULT_LABEL, UNLISTED_HONESTY_COPY } from '../../portal/js/directory.js';
import {
  copyToClipboard,
  createPressTwice,
  formatDuration,
  formatTimeLeft,
  formatUTCDate,
  formatUTCTime,
  relativeTime,
} from '../../portal/js/dom.js';
import { createHerdSection, HERD_SEARCH_MIN_MEMBERS } from '../../portal/js/herd.js';
import { createHostBuilderSection } from '../../portal/js/host_builder.js';
import { createInvitesSection } from '../../portal/js/invites.js';
import { createPenCodeSection } from '../../portal/js/pen_code.js';
import { applyWorkTheme } from '../../portal/js/theme.js';
import { initPortal, PORTAL_VIEWS, resolvePortalView } from '../../portal/portal.js';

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
    this.placeholder = '';
    this.textContent = '';
    this.dataset = {};
    this.attrs = {};
    this.children = [];
    this.onclick = null;
    this.oninput = null;
    this.onsubmit = null;
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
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
  replaceWith(next) {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) {
      Object.defineProperty(next, 'parentNode', { value: this.parentNode, writable: true, configurable: true, enumerable: false });
      this.parentNode.children[idx] = next;
    }
  }
  contains(target) {
    if (target === this) return true;
    for (const c of this.children) {
      if (c && typeof c.contains === 'function' && c.contains(target)) return true;
    }
    return false;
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
  focus() {
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
  }
}

function makeFakeDoc(ids = []) {
  const byId = Object.fromEntries(ids.map(id => [id, new FakeNode('div', id)]));
  const doc = {
    getElementById: id => byId[id] || null,
    createElement: tag => {
      const node = new FakeNode(tag);
      node.ownerDocument = doc;
      return node;
    },
    createTextNode: text => ({ textContent: String(text) }),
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

test('pressTwice requires same connected button, restores label on 2nd click/expiry, and rejects stale re-rendered buttons', () => {
  const timers = new Map();
  let nextId = 1;
  const pressTwice = createPressTwice({
    setTimer(fn) {
      const id = nextId++;
      timers.set(id, fn);
      return id;
    },
    clearTimer(id) {
      timers.delete(id);
    },
  });

  const btn1 = new FakeNode('button');
  btn1.textContent = 'Remove';

  // 1st click arms and changes text.
  assert.equal(pressTwice('dev1', btn1, 'Remove laptop?'), false);
  assert.equal(btn1.textContent, 'Remove laptop?');
  assert.equal(btn1.classList.contains('armed'), true);

  // 2nd click on same connected button restores original label and fires.
  assert.equal(pressTwice('dev1', btn1, 'Remove laptop?'), true);
  assert.equal(btn1.textContent, 'Remove');
  assert.equal(btn1.classList.contains('armed'), false);
  assert.equal(timers.size, 0);

  // Arm btn1, then simulate DOM re-render producing a fresh btn2 with the same key:
  // clicking btn2 must re-arm rather than firing destructively on its 1st click.
  assert.equal(pressTwice('dev1', btn1, 'Remove laptop?'), false);
  btn1.isConnected = false;
  const btn2 = new FakeNode('button');
  btn2.textContent = 'Remove';
  assert.equal(pressTwice('dev1', btn2, 'Remove laptop?'), false);
  assert.equal(btn2.textContent, 'Remove laptop?');
  assert.equal(btn2.classList.contains('armed'), true);

  // Timeout restores original label.
  for (const fn of [...timers.values()]) fn();
  assert.equal(btn2.textContent, 'Remove');
  assert.equal(btn2.classList.contains('armed'), false);
});

test('renderBillingBanner keeps Renew now disabled on successful navigation and re-enables on error', async () => {
  const { doc, byId } = makeFakeDoc(['billing-banner']);
  const navigated = [];
  let mode = 'ok';

  renderBillingBanner(
    {
      doc,
      api: async () => {
        if (mode === 'ok') return { url: 'https://billing.example.com/renew/abc' };
        if (mode === 'bad-url') return { url: 'javascript:alert(1)' };
        throw new Error('billing service unavailable');
      },
      navigate: url => navigated.push(url),
      now: () => Date.UTC(2026, 10, 26, 12, 0, 0),
    },
    { is_admin: true },
    { state: 'renew_only', can_renew: true, wake_until: '2026-11-26T12:20:00Z' },
  );

  assert.equal(byId['billing-banner'].hidden, false);
  const renewBtn = findButton(byId['billing-banner'], 'Renew now');
  assert.ok(renewBtn, 'expected Renew now button');

  // Regression check: on successful navigation, button must remain disabled
  // instead of being re-enabled by a finally block while navigation is in flight.
  await renewBtn.onclick();
  assert.deepEqual(navigated, ['https://billing.example.com/renew/abc']);
  assert.equal(renewBtn.disabled, true, 'Renew now must stay disabled during navigation');

  // On API error, button re-enables and error banner displays the message.
  mode = 'err';
  renewBtn.disabled = false;
  await renewBtn.onclick();
  assert.equal(renewBtn.disabled, false);
  const errP = byId['billing-banner'].children[1];
  assert.equal(errP.hidden, false);
  assert.equal(errP.textContent, 'billing service unavailable');

  // Non-https URL is rejected and re-enables button.
  mode = 'bad-url';
  await renewBtn.onclick();
  assert.equal(renewBtn.disabled, false);
  assert.equal(errP.hidden, false);
  assert.match(errP.textContent, /not returned/i);
});

test('renderPenDelete gates submit on pen name match and keeps button disabled on navigation', async () => {
  const { doc, byId } = makeFakeDoc([
    'pen-delete',
    'pen-delete-name',
    'pen-delete-lead-name',
    'pen-delete-label',
    'pen-delete-input',
    'pen-delete-bullets',
    'pen-delete-open-row',
    'pen-delete-confirm-box',
    'pen-delete-go',
    'pen-delete-err',
    'pen-delete-open',
    'pen-delete-cancel',
    'pen-delete-form',
  ]);

  const navigated = [];
  let failOnce = true;
  renderPenDelete(
    {
      doc,
      api: async () => {
        if (failOnce) {
          failOnce = false;
          throw new Error('rate limited');
        }
        return { url: 'https://billing.example.com/delete/xyz' };
      },
      navigate: url => navigated.push(url),
    },
    {
      is_owner: true,
      pen_delete: { can_delete: true, pen: 'bobo', member_count: 3, device_count: 5, other_owners: ['bob'] },
    },
  );

  byId['pen-delete-open'].onclick();
  assert.equal(byId['pen-delete-go'].disabled, true);

  // Oversize pasted confirmation (>63 code points) shows an explicit error instead of silently truncating.
  byId['pen-delete-input'].value = 'a'.repeat(70);
  byId['pen-delete-input'].oninput();
  assert.equal(byId['pen-delete-err'].hidden, false);
  assert.match(byId['pen-delete-err'].textContent, /max 63 characters/);
  assert.equal(byId['pen-delete-go'].disabled, true);

  byId['pen-delete-input'].value = 'BOBO';
  byId['pen-delete-input'].oninput();
  assert.equal(byId['pen-delete-err'].hidden, true);
  assert.equal(byId['pen-delete-go'].disabled, false);

  // First attempt fails -> error shown and button re-enabled because input still matches.
  await byId['pen-delete-form'].onsubmit({ preventDefault() {} });
  assert.equal(byId['pen-delete-err'].hidden, false);
  assert.equal(byId['pen-delete-err'].textContent, 'rate limited');
  assert.equal(byId['pen-delete-go'].disabled, false);

  // Second attempt succeeds -> navigates and keeps button disabled.
  await byId['pen-delete-form'].onsubmit({ preventDefault() {} });
  assert.deepEqual(navigated, ['https://billing.example.com/delete/xyz']);
  assert.equal(byId['pen-delete-go'].disabled, true);
});

test('relativeTime formats seconds, minutes, hours, days, and empty/invalid inputs', () => {
  const now = Date.UTC(2026, 10, 26, 12, 0, 0);
  assert.equal(relativeTime('', now), '');
  assert.equal(relativeTime('not-a-date', now), '');
  assert.equal(relativeTime(new Date(now - 15_000).toISOString(), now), 'just now');
  assert.equal(relativeTime(new Date(now - 5 * 60_000).toISOString(), now), '5m ago');
  assert.equal(relativeTime(new Date(now - 3 * 3600_000).toISOString(), now), '3h ago');
  assert.equal(relativeTime(new Date(now - 4 * 86400_000).toISOString(), now), '4d ago');
});

test('formatUTCDate and formatUTCTime format ISO strings and Dates without string slicing', () => {
  assert.equal(formatUTCDate('2026-11-05T09:07:00Z'), '2026-11-05');
  assert.equal(formatUTCTime('2026-11-05T09:07:00Z'), '09:07');
  assert.equal(formatUTCDate(new Date(Date.UTC(2026, 0, 2, 3, 4))), '2026-01-02');
  assert.equal(formatUTCTime(new Date(Date.UTC(2026, 0, 2, 3, 4))), '03:04');
  assert.equal(formatUTCDate('not-a-date'), '');
  assert.equal(formatUTCTime(''), '');
});

function findByTag(root, tag) {
  if (root.tag === tag) return root;
  for (const child of root.children || []) {
    const found = findByTag(child, tag);
    if (found) return found;
  }
  return null;
}

test('renderDirectory provides Copy URL to all members and inline Edit note + press-twice Remove to managers', async () => {
  const { byId, doc } = makeFakeDoc(['sites', 'sites-err', 'sites-info', 'sites-empty', 'directory', 'copy-toast']);
  byId['copy-toast'].hidden = true;
  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    return { ok: true };
  };
  let copied = '';
  const clipboard = { writeText: async text => { copied = text; } };
  let refreshed = 0;
  const pressTwice = createPressTwice({ setTimer: () => 1, clearTimer() {} });

  const sites = [
    {
      name: 'other.demo.pens.example.com',
      member: 'alice',
      note: 'Read-only site',
      can_manage: false,
    },
    {
      name: 'photos.demo.pens.example.com',
      short_name: 'photos',
      member: 'bob',
      note: 'Old note',
      can_manage: true,
      remove_device_id: 42,
    },
    {
      name: 'sub.app.demo.pens.example.com',
      short_name: 'sub.app',
      member: 'bob',
      note: '',
      can_manage: true,
    },
  ];

  renderDirectory(doc, sites, {
    api,
    pressTwice,
    clipboard,
    onAfterChange: async () => { refreshed += 1; },
  });

  const items = byId.directory.children;
  assert.equal(items.length, 3);

  // Unmanaged site: Copy URL only, no Edit note or Remove buttons.
  const copyOther = findButton(items[0], 'Copy URL');
  assert.ok(copyOther);
  assert.equal(findButton(items[0], 'Edit note'), null);
  assert.equal(findButton(items[0], 'Remove'), null);
  await copyOther.onclick();
  assert.equal(copied, 'https://other.demo.pens.example.com');
  assert.equal(copyOther.textContent, 'Copied');
  assert.equal(byId['copy-toast'].hidden, false);
  assert.equal(byId['copy-toast'].textContent, 'Copied to clipboard');

  // Managed server site: inline Edit note sends PATCH /names/photos.
  const editBtn = findButton(items[1], 'Edit note');
  assert.ok(editBtn);
  editBtn.onclick();
  const form = findByTag(items[1], 'form');
  const input = findByTag(form, 'input');
  assert.equal(input.value, 'Old note');
  assert.equal(input.maxLength, undefined, 'note input must not use maxLength');
  input.value = 'Summer trip';
  await form.onsubmit({ preventDefault() {} });
  assert.deepEqual(apiCalls[0], {
    method: 'PATCH',
    path: '/names/photos',
    body: { note: 'Summer trip' },
  });
  assert.equal(refreshed, 1);

  // Managed sole-name server site: press-twice Remove warns about server disconnect and sends ?only_name=.
  const rmServer = findButton(items[1], 'Remove');
  assert.ok(rmServer);
  await rmServer.onclick();
  assert.equal(apiCalls.length, 1);
  assert.equal(rmServer.textContent, 'Remove photos and disconnect its server?');
  await rmServer.onclick();
  assert.deepEqual(apiCalls[1], { method: 'DELETE', path: '/devices/42?only_name=photos', body: undefined });
  assert.equal(byId['sites-info'].hidden, false);
  assert.ok(byId['sites-info'].textContent.includes('hogman share stop photos'));

  // Managed non-sole-server site: press-twice Remove calls DELETE /names/sub.app.
  const rmName = findButton(items[2], 'Remove');
  assert.ok(rmName);
  await rmName.onclick();
  await rmName.onclick();
  assert.deepEqual(apiCalls[2], { method: 'DELETE', path: '/names/sub.app', body: undefined });
});

test('portal share_commands.js stays byte-for-byte identical to join-page commands.js and portal HTML/copy guards hold', () => {
  const syncedPairs = [
    ['../../join-page/commands.js', '../../portal/js/share_commands.js'],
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

  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  for (const id of ['host-name', 'host-target', 'host-note']) {
    const m = html.match(new RegExp(`<input[^>]*id="${id}"[^>]*>`));
    assert.ok(m, `missing #${id} input in core/portal/index.html`);
    assert.ok(!/maxlength=/i.test(m[0]), `#${id} must not use HTML maxlength`);
  }

  // 5-view left-sidebar app shell structure: views and nav links in exact order, no duplicate Devices/Pending lists.
  const viewSites = html.indexOf('<div id="view-sites"');
  const viewDevices = html.indexOf('<div id="view-devices"');
  const viewMembers = html.indexOf('<div id="view-members"');
  const viewActivity = html.indexOf('<div id="view-activity"');
  const viewSettings = html.indexOf('<div id="view-settings"');
  assert.ok(
    viewSites > 0 && viewDevices > viewSites && viewMembers > viewDevices && viewActivity > viewMembers && viewSettings > viewActivity,
    'portal HTML must define the 5 views in order: sites, devices, members, activity, settings',
  );
  const navSites = html.indexOf('id="nav-sites"');
  const navDevices = html.indexOf('id="nav-devices"');
  const navMembers = html.indexOf('id="nav-members"');
  const navActivity = html.indexOf('id="nav-activity"');
  const navSettings = html.indexOf('id="nav-settings"');
  assert.ok(
    navSites > 0 && navDevices > navSites && navMembers > navDevices && navActivity > navMembers && navSettings > navActivity,
    'sidebar nav must order Shared · Devices · People · Activity · Settings',
  );
  // #host ("Share something") is always visible on the Shared view (no hidden attribute or toggle/close buttons).
  assert.match(html, /<section id="host" class="panel">/);
  assert.doesNotMatch(html, /<section id="host"[^>]*\bhidden\b/);
  // #invite-card and #pen-code-card are folded inside #view-members (no detached #view-invite or #nav-invite).
  const inviteCardPos = html.indexOf('id="invite-card"');
  const penCodeCardPos = html.indexOf('id="pen-code-card"');
  assert.ok(
    inviteCardPos > viewMembers && inviteCardPos < viewActivity && penCodeCardPos > inviteCardPos && penCodeCardPos < viewActivity,
    'invite-card and pen-code-card must live inside #view-members',
  );

  // Removed legacy/duplicate elements and CSP guards.
  for (const removedId of [
    'id="add-server"', 'id="phone-line"', 'id="host-remote-box"',
    'id="overview"', 'id="all-devices"', 'id="my-pending-keys"', 'id="admin-pending-keys"',
  ]) {
    assert.ok(!html.includes(removedId), `core/portal/index.html must not contain removed/duplicate ${removedId}`);
  }
  assert.ok(!/\sstyle\s*=/i.test(html), 'core/portal/index.html must not contain inline style attributes');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'core/portal/index.html must not contain inline scripts');

  // Drop "share link" everywhere in portal HTML/JS, and never hardcode device-key TTL in static HTML or theme.js.
  for (const rel of [
    '../../portal/index.html',
    '../../portal/portal.js',
    '../../portal/js/devices.js',
    '../../portal/js/host_builder.js',
    '../../portal/js/theme.js',
  ]) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
    assert.ok(!/share link/i.test(src), `${rel} must not contain "share link"`);
  }
  const themeSrc = fs.readFileSync(new URL('../../portal/js/theme.js', import.meta.url), 'utf8');
  for (const [label, src] of [['index.html', html], ['theme.js', themeSrc]]) {
    assert.ok(!/expires in (?:1|an) hour|valid 7 days/i.test(src), `${label} must not hardcode device-key TTL`);
  }
});

test('formatDuration and formatTimeLeft format multi-day and sub-hour TTLs cleanly', () => {
  assert.equal(formatDuration(7 * 86400), '7 days');
  assert.equal(formatDuration(86400), '1 day');
  assert.equal(formatDuration(3600), '1 hour');
  assert.equal(formatDuration(7200), '2 hours');
  assert.equal(formatDuration(1800), '30 minutes');
  assert.equal(formatDuration(0), '');

  const now = 1_700_000_000_000;
  const nowSec = Math.floor(now / 1000);
  assert.equal(formatTimeLeft(nowSec + 7 * 86400, now), '7 days');
  assert.equal(formatTimeLeft(nowSec + 24 * 3600, now), '24 hours');
  assert.equal(formatTimeLeft(nowSec + 3600, now), '60 min');
  assert.equal(formatTimeLeft(nowSec + 30, now), 'under 1 min');
  assert.equal(formatTimeLeft(nowSec - 1, now), '');
});

test('createDevicesSection unifies member/admin device lists, filters Mine|All|Personal|Servers, and keeps a single pending keys list', async () => {
  const ids = [
    'devices-panel', 'devices', 'devices-count', 'devices-empty', 'devices-err',
    'devices-intro', 'devices-filter-bar', 'devices-q', 'devices-filter', 'devices-refresh',
    'device-card-hint', 'add-device-card', 'add-device-close', 'adderr',
    'pending-keys-wrap', 'pending-keys-title', 'pending-keys', 'pending-keys-err',
    'add-personal', 'newlink', 'qr', 'computer-line', 'linktext', 'copy', 'expires',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  byId.qr.removeAttribute = () => {};

  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    if (method === 'POST' && path === '/devices') {
      return {
        id: 77,
        code: 'k7m4-p9x2-q3w8',
        short_join: 'demo/k7m4-p9x2-q3w8',
        join_link: 'https://demo.gate.hogman.network/join#d=k7m4-p9x2-q3w8',
        join_qr_svg: '<svg/>',
        expires_at: 1_700_000_000 + 7 * 86400,
      };
    }
    if (method === 'GET' && path === '/admin/devices') {
      return [
        { id: 1, name: 'macbook', kind: 'personal', member: 'alice', online: true },
        { id: 2, name: 'bob-pc', kind: 'personal', member: 'bob', online: false },
        { id: 3, name: 'photos-srv', kind: 'server', member: 'alice', online: true },
      ];
    }
    if (method === 'GET' && path === '/admin/device-keys') {
      return [
        { id: 12, kind: 'personal', member: 'alice', created_at: 1_700_000_000, expires_at: 1_700_604_800 },
        { id: 21, kind: 'server', member: 'bob', created_at: 1_700_000_100, expires_at: 1_700_604_900 },
      ];
    }
    return { ok: true };
  };
  const pressTwice = createPressTwice({ setTimer: () => 1, clearTimer() {} });
  const cancelledIds = [];
  let createdCount = 0;
  let isWork = false;
  let me = {
    is_admin: false,
    member: { id: 1, handle: 'alice' },
    this_device: { id: 1, name: 'macbook' },
    device_key_ttl_seconds: 7 * 86400,
    devices: [{ id: 1, name: 'macbook', kind: 'personal' }],
    pending_device_keys: [
      { id: 12, kind: 'personal', created_at: 1_700_000_000, expires_at: 1_700_604_800 },
      { id: 13, kind: 'server', created_at: 1_700_000_100, expires_at: 1_700_604_900 },
    ],
  };

  const section = createDevicesSection({
    doc,
    api,
    pressTwice,
    getMe: () => me,
    getIsWork: () => isWork,
    onAfterDelete: async () => {},
    onAfterCancelKey: async id => { cancelledIds.push(id); },
  });

  // Regular member sees only own devices + own pending setup links; filter bar hidden; zero admin calls.
  section.render();
  assert.equal(byId['devices-filter-bar'].hidden, true);
  assert.ok(byId['device-card-hint'].textContent.includes('(valid 7 days)'));
  assert.equal(byId['pending-keys-wrap'].hidden, false);
  assert.equal(byId['pending-keys'].children.length, 2);

  // Press-twice Cancel on key #12 sends DELETE /device-keys/12.
  const cancelBtn = findButton(byId['pending-keys'].children[0], 'Cancel');
  assert.ok(cancelBtn);
  await cancelBtn.onclick();
  assert.equal(apiCalls.length, 0);
  await cancelBtn.onclick();
  assert.deepEqual(apiCalls[0], { method: 'DELETE', path: '/device-keys/12', body: undefined });
  assert.deepEqual(cancelledIds, [12]);

  // Changing device_key_ttl_seconds + Work theme updates card hint dynamically.
  isWork = true;
  me = { ...me, device_key_ttl_seconds: 3600, pending_device_keys: [] };
  section.render();
  assert.ok(byId['device-card-hint'].textContent.includes('workstation'));
  assert.ok(byId['device-card-hint'].textContent.includes('(valid 1 hour)'));
  assert.equal(byId['pending-keys-wrap'].hidden, true);

  // Admin loads unified pen devices and filters Mine | All | Personal | Servers cleanly.
  isWork = false;
  me = { ...me, is_admin: true };
  await section.load();
  assert.equal(byId['devices-filter-bar'].hidden, false);
  assert.equal(byId.devices.children.length, 3);
  assert.equal(byId['pending-keys'].children.length, 2);

  section.setScope('mine');
  assert.equal(byId.devices.children.length, 2); // alice's macbook + photos-srv
  assert.equal(byId['pending-keys'].children.length, 1); // only alice's pending key #12

  section.setScope('server');
  assert.equal(byId.devices.children.length, 1);
  assert.equal(byId['pending-keys'].children.length, 2); // pen-wide pending list shows member handle
  const headChildren = byId['pending-keys'].children[1].children[0].children[0].children;
  assert.ok(headChildren.some(c => c.textContent === 'bob'), 'admin pending key row must show member handle');

  // Personal device adder mints one-time link, shows link + QR, and hides on cancel.
  const adder = createDeviceLinkAdder({
    doc,
    api,
    clipboard: { writeText: async () => {} },
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    now: () => 1_700_000_000_000,
    onKeyCreated: async () => { createdCount += 1; },
  });
  await byId['add-personal'].onclick();
  assert.deepEqual(apiCalls[apiCalls.length - 1], { method: 'POST', path: '/devices', body: { kind: 'personal' } });
  assert.equal(byId.newlink.hidden, false);
  assert.equal(byId.linktext.textContent, 'https://demo.gate.hogman.network/join#d=k7m4-p9x2-q3w8');
  assert.ok(byId.expires.textContent.includes('7 days'));
  assert.equal(createdCount, 1);

  adder.notifyKeyCancelled(77);
  assert.equal(byId.newlink.hidden, true);
});

test('createHostBuilderSection renders hogman connect with hidden-prompt code (no secret in argv, no --allow-node), Pen Lock note, collapsible CLI hogman share, and manages key lifecycle', async () => {
  const ids = [
    'host-mode-hint', 'host-step-fields', 'host-step2-title', 'host-name', 'host-name-row', 'host-private',
    'host-target-label', 'host-target', 'host-note', 'host-note-label', 'host-preview', 'host-name-err',
    'host-target-err', 'host-note-err', 'host-step3-title', 'host-remote-cta',
    'host-get-cmd', 'host-remote-cta-hint', 'host-cmd-box', 'host-cmd-lead',
    'host-cmd', 'host-copy', 'host-fresh-cmd', 'host-copied', 'host-link-expires',
    'host-existing-box', 'host-existing-lead', 'host-existing-cmd', 'host-copy-existing',
    'host-stdin-link-wrap', 'host-stdin-link-lead',
    'host-stdin-link', 'host-copy-stdin-link', 'host-penlock-note', 'host-install-note', 'host-key-warn', 'host-wizard-tip',
    'host-cli-share-details', 'host-cli-share-cmd', 'host-copy-cli-share', 'host-cli-customize',
    'host-browser-details', 'host-share-link', 'host-copy-link', 'host-remote-err',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  const modeBtns = [
    Object.assign(new FakeNode('button'), { dataset: { mode: 'local' } }),
    Object.assign(new FakeNode('button'), { dataset: { mode: 'remote' } }),
  ];
  const osBtns = [
    Object.assign(new FakeNode('button'), { dataset: { os: 'unix' } }),
    Object.assign(new FakeNode('button'), { dataset: { os: 'win' } }),
  ];
  const presetBtns = [
    Object.assign(new FakeNode('button'), { dataset: { preset: 'media' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'port' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'folder' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'lan' } }),
  ];
  doc.querySelector = sel => {
    if (sel === '#host-mode button[data-mode="local"]') return modeBtns[0];
    if (sel === '#host-mode button[data-mode="remote"]') return modeBtns[1];
    return null;
  };
  doc.querySelectorAll = sel => {
    if (sel === '#host-mode button') return modeBtns;
    if (sel === '#host-os button') return osBtns;
    if (sel === '#host-presets button') return presetBtns;
    return [];
  };

  let nowMs = 1_700_000_000_000;
  let intervalFn = null;
  let copied = '';
  let nextKeyId = 101;
  let keysChangedCalls = 0;
  let failDeleteStatus = 0;
  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    if (method === 'DELETE') {
      if (failDeleteStatus) {
        const err = new Error('delete error');
        err.status = failDeleteStatus;
        throw err;
      }
      return { ok: true };
    }
    const id = nextKeyId++;
    const codes = ['k7m4-p9x2-q3w1', 'k7m4-p9x2-q3w2', 'k7m4-p9x2-q3w3', 'k7m4-p9x2-q3w4'];
    const code = codes[(id - 101) % codes.length];
    return {
      id,
      code,
      short_join: `demo/${code}`,
      join_link: `https://demo.gate.hogman.network/join#s=${code}`,
      created_at: Math.floor(nowMs / 1000),
      expires_at: Math.floor(nowMs / 1000) + 7 * 86400,
    };
  };

  const sites = [{ name: 'taken.demo.pens.hogman.network', member: 'alice', note: 'Existing' }];
  const section = createHostBuilderSection({
    doc,
    api,
    clipboard: { writeText: async t => { copied = t; } },
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)',
    getMe: () => ({
      zone: 'demo.pens.hogman.network',
      this_device: { id: 1, name: 'my-mac' },
      devices: [{ id: 1 }],
    }),
    getIsWork: () => false,
    getCachedSites: () => sites,
    onKeysChanged: async () => { keysChangedCalls += 1; },
    setIntervalFn: fn => { intervalFn = fn; return 1; },
    clearIntervalFn: () => { intervalFn = null; },
    now: () => nowMs,
  });

  // Starts in local mode with step 2 fields visible and Copy disabled until fields are filled; 0 API calls.
  assert.equal(byId['host-step-fields'].hidden, false);
  assert.equal(byId['host-remote-cta'].hidden, true);
  assert.equal(byId['host-cmd-box'].hidden, false);
  assert.equal(byId['host-copy'].disabled, true);
  assert.equal(byId['host-penlock-note'].hidden, true);
  assert.equal(byId['host-cli-share-details'].hidden, true);
  assert.ok(byId['host-mode-hint'].textContent.includes('my-mac'));
  assert.equal(apiCalls.length, 0);

  // Port 8096 (media) chip populates 8096; collision check rejects taken site name.
  byId['host-name'].value = 'taken';
  byId['host-name'].oninput();
  presetBtns[0].onclick();
  assert.equal(byId['host-target'].value, '8096');
  assert.equal(byId['host-name-err'].hidden, false);
  assert.ok(byId['host-name-err'].textContent.includes('already in use'));
  assert.equal(byId['host-copy'].disabled, true);

  // Unused name + folder preset produces short ~/hogman share command (0 API calls).
  byId['host-name'].value = 'photos';
  byId['host-name'].oninput();
  presetBtns[2].onclick(); // ~/Photos
  byId['host-note'].value = 'Bob\u2019s trips';
  byId['host-note'].oninput();
  assert.equal(byId['host-name-err'].hidden, true);
  assert.equal(byId['host-copy'].disabled, false);
  assert.equal(byId['host-cmd'].textContent, `~/hogman share --pen demo photos ~/Photos --note='Bob\u2019s trips'`);
  assert.equal(byId['host-key-warn'].hidden, true);

  // Windows tab doubles curly quote U+2019 cleanly in local PowerShell command.
  osBtns[1].onclick();
  assert.equal(
    byId['host-cmd'].textContent,
    `& "$env:USERPROFILE\\hogman.exe" 'share' '--pen' 'demo' 'photos' ($HOME + '\\Photos') '--note=Bob\u2019\u2019s trips'`,
  );
  await byId['host-copy'].onclick();
  assert.equal(copied, byId['host-cmd'].textContent);

  // Switch to Mac/Linux + Connect a machine (remote) mode:
  // Step 2 share fields are hidden (uncluttered), Pen Lock + `hogman lock connect-code` -> `hogman connect` guidance is shown immediately,
  // CTA enabled immediately, ZERO API calls before click.
  osBtns[0].onclick();
  modeBtns[1].onclick();
  assert.equal(byId['host-step-fields'].hidden, true);
  assert.equal(byId['host-penlock-note'].hidden, false);
  assert.equal(byId['host-penlock-note'].textContent, CONNECT_PENLOCK_NOTE);
  assert.match(byId['host-penlock-note'].textContent, /~\/hogman lock connect-code/);
  assert.match(byId['host-penlock-note'].textContent, /~\/hogman connect/);
  assert.match(byId['host-penlock-note'].textContent, /genesis_aum_hash/);
  assert.match(byId['host-penlock-note'].textContent, /~\/hogman lock approve/);
  assert.match(byId['host-penlock-note'].textContent, /~\/hogman lock approve-site/);
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-install-note'].hidden, true);
  assert.equal(byId['host-get-cmd'].disabled, false);
  assert.equal(apiCalls.length, 0);
  assert.match(byId['host-mode-hint'].textContent, /one initial terminal\/SSH command.*browser/i);

  // Explicit click on "Generate setup code" mints key #101 (an unlocked portal `s=` code):
  // primary command leads with `~/hogman connect --no-console` (shares-only, succeeds on first try with portal code;
  // NO secret in argv, NO --allow-node, NO start.sh --link-stdin connect),
  // hidden-prompt code, Pen Lock `~/hogman connect` secondary command, separate binary install note,
  // and collapsible one-off CLI `hogman share` option.
  await byId['host-get-cmd'].onclick();
  assert.deepEqual(apiCalls[0], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.equal(keysChangedCalls, 1);
  assert.equal(byId['host-remote-cta'].hidden, true);
  assert.equal(byId['host-cmd-box'].hidden, false);
  assert.equal(byId['host-copy'].disabled, false);
  assert.equal(byId['host-key-warn'].hidden, false);
  assert.ok(byId['host-link-expires'].textContent.includes('7 days'));
  assert.equal(byId['host-cmd'].textContent, '~/hogman connect --no-console');
  assert.match(byId['host-cmd-lead'].textContent, /Shares-only \(portal setup code\)/i);
  assert.ok(!byId['host-cmd'].textContent.includes('k7m4-p9x2-q3w1'), 'connect command must not embed secret in argv');
  assert.ok(!byId['host-cmd'].textContent.includes('--allow-node'), 'connect command must not emit --allow-node');
  assert.equal(byId['host-penlock-note'].hidden, false);
  assert.equal(byId['host-penlock-note'].textContent, CONNECT_PENLOCK_NOTE);
  assert.equal(byId['host-existing-box'].hidden, false);
  assert.equal(byId['host-existing-cmd'].textContent, '~/hogman connect');
  assert.match(byId['host-existing-lead'].textContent, /hogman lock connect-code/);
  assert.ok(!byId['host-existing-cmd'].textContent.includes('k7m4-p9x2-q3w1'), 'Pen Lock connect command must not embed secret in argv');
  assert.doesNotMatch(byId['host-existing-cmd'].textContent, /--link-stdin\s+connect|start\.sh|start\.ps1/i);
  assert.equal(byId['host-install-note'].hidden, false);
  assert.equal(byId['host-install-note'].textContent, CONNECT_INSTALL_NOTE);
  assert.doesNotMatch(byId['host-install-note'].textContent, /--link-stdin\s+connect|start\.sh|start\.ps1/i);
  assert.equal(byId['host-stdin-link-wrap'].hidden, false);
  assert.equal(byId['host-stdin-link'].textContent, 'demo/k7m4-p9x2-q3w1');
  await byId['host-copy-stdin-link'].onclick();
  assert.equal(copied, 'demo/k7m4-p9x2-q3w1');

  // Collapsible one-off CLI/container share option renders placeholder `hogman share --link-stdin` cleanly (no secret in argv).
  assert.equal(byId['host-cli-share-details'].hidden, false);
  assert.equal(byId['host-cli-share-cmd'].textContent, '~/hogman share <name> <port> --link-stdin');
  assert.ok(!byId['host-cli-share-cmd'].textContent.includes('k7m4-p9x2-q3w1'));

  // Clicking "Pre-fill name & target" reveals optional fields and live-fills CLI share command without minting a second key.
  const callsBeforeCustomize = apiCalls.length;
  byId['host-cli-customize'].onclick();
  assert.equal(byId['host-step-fields'].hidden, false);
  assert.equal(apiCalls.length, callsBeforeCustomize);
  assert.equal(byId['host-cli-share-cmd'].textContent, `~/hogman share photos ~/Photos --note='Bob\u2019s trips' --link-stdin`);
  assert.equal(byId['host-cmd'].textContent, '~/hogman connect --no-console', 'primary portal Connect a machine command stays hogman connect --no-console');

  // Windows tab emits PowerShell portal `--no-console`, Pen Lock `connect`, and CLI share commands with zero secret in argv, zero --allow-node, and zero start.ps1 -LinkStdin connect.
  osBtns[1].onclick();
  assert.equal(byId['host-cmd'].textContent, '& "$env:USERPROFILE\\hogman.exe" connect --no-console');
  assert.equal(byId['host-existing-cmd'].textContent, '& "$env:USERPROFILE\\hogman.exe" connect');
  assert.equal(byId['host-penlock-note'].textContent, CONNECT_PENLOCK_NOTE_WIN);
  assert.match(byId['host-penlock-note'].textContent, /hogman\.exe lock connect-code/);
  assert.match(byId['host-penlock-note'].textContent, /& "\$env:USERPROFILE\\hogman\.exe" connect/);
  assert.doesNotMatch(byId['host-existing-cmd'].textContent, /-LinkStdin\s+['"]?connect|start\.ps1/i);
  assert.ok(!byId['host-existing-cmd'].textContent.includes('k7m4-p9x2-q3w1'));
  assert.equal(
    byId['host-cli-share-cmd'].textContent,
    `& "$env:USERPROFILE\\hogman.exe" 'share' 'photos' ($HOME + '\\Photos') '--note=Bob\u2019\u2019s trips' '--link-stdin'`,
  );
  assert.ok(!byId['host-cli-share-cmd'].textContent.includes('k7m4-p9x2-q3w1'));
  osBtns[0].onclick();

  // Invalid or taken name while CLI customize is open only disables CLI share copy; primary `hogman connect` remains copyable.
  byId['host-name'].value = 'taken';
  byId['host-name'].oninput();
  assert.equal(byId['host-copy-cli-share'].disabled, true);
  assert.equal(byId['host-copy'].disabled, false);
  byId['host-name'].value = 'photos';
  byId['host-name'].oninput();
  assert.equal(byId['host-copy-cli-share'].disabled, false);
  await byId['host-copy-cli-share'].onclick();
  assert.equal(copied, byId['host-cli-share-cmd'].textContent);

  // "Generate a fresh setup code" revokes ONLY key #101 before minting key #102.
  await byId['host-fresh-cmd'].onclick();
  assert.deepEqual(apiCalls[1], { method: 'DELETE', path: '/device-keys/101', body: undefined });
  assert.deepEqual(apiCalls[2], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.equal(byId['host-stdin-link'].textContent, 'demo/k7m4-p9x2-q3w2');
  assert.ok(!byId['host-cmd'].textContent.includes('k7m4-p9x2-q3w2'));
  assert.equal(keysChangedCalls, 2);

  // If DELETE fails with non-404 (500), fresh generate aborts without minting a second key.
  failDeleteStatus = 500;
  await byId['host-fresh-cmd'].onclick();
  assert.equal(apiCalls.length, 4); // only the failed DELETE, no POST
  assert.equal(byId['host-remote-err'].hidden, false);
  assert.equal(byId['host-stdin-link'].textContent, 'demo/k7m4-p9x2-q3w2');

  // If prior key returned 404 (already used/expired), fresh generate proceeds cleanly to mint #103.
  failDeleteStatus = 404;
  await byId['host-fresh-cmd'].onclick();
  assert.deepEqual(apiCalls[4], { method: 'DELETE', path: '/device-keys/102', body: undefined });
  assert.deepEqual(apiCalls[5], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.equal(byId['host-stdin-link'].textContent, 'demo/k7m4-p9x2-q3w3');
  failDeleteStatus = 0;

  // External cancellation of key #103 clears the box and returns to CTA cleanly.
  section.notifyKeyCancelled(103);
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-cli-share-cmd'].textContent, '');

  // Mint #104, verify stale pre-mint pending_device_keys fetch is ignored, then redeemed key clears box immediately.
  await byId['host-get-cmd'].onclick();
  assert.equal(byId['host-cmd-box'].hidden, false);
  assert.equal(byId['host-stdin-link'].textContent, 'demo/k7m4-p9x2-q3w4');
  // A fetch started BEFORE minting (fetchedAt < mintedAt) must NOT wipe the freshly minted key.
  section.syncPendingKeys([], { fetchedAt: nowMs - 100 });
  assert.equal(byId['host-cmd-box'].hidden, false);
  // A fetch started AFTER minting that still contains key #104 keeps it visible.
  section.syncPendingKeys([{ id: 104, kind: 'server' }], { fetchedAt: nowMs + 100 });
  assert.equal(byId['host-cmd-box'].hidden, false);
  // Once key #104 is redeemed (disappears from pending_device_keys), command & code are wiped immediately.
  section.syncPendingKeys([], { fetchedAt: nowMs + 200 });
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-cmd'].textContent, '');
  assert.equal(byId['host-share-link'].textContent, '');
  assert.equal(byId['host-stdin-link'].textContent, '');
  assert.equal(byId['host-cli-share-cmd'].textContent, '');
  assert.match(byId['host-remote-cta-hint'].textContent, /used or cancelled/i);

  // Mint #105 and verify Copy click rejects an expired code even if setInterval has not ticked yet.
  await byId['host-get-cmd'].onclick();
  assert.equal(byId['host-cmd-box'].hidden, false);
  copied = '';
  nowMs += 7 * 86400 * 1000 + 1000;
  await byId['host-copy'].onclick();
  assert.equal(copied, '', 'copying an expired setup code must be blocked even before interval ticks');
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-key-warn'].hidden, true);
  assert.match(byId['host-remote-cta-hint'].textContent, /expired/i);

  // Local mode remains unchanged (still requires Name and Target).
  byId['host-name'].value = '';
  byId['host-name'].oninput();
  byId['host-target'].value = '';
  byId['host-target'].oninput();
  modeBtns[0].onclick();
  assert.equal(byId['host-step-fields'].hidden, false);
  assert.equal(byId['host-copy'].disabled, true);
  section.setMode('remote');
  assert.equal(section.getMode(), 'remote');

  // Mint #106 and verify interval tick expiry also clears command and returns to CTA cleanly.
  await byId['host-get-cmd'].onclick();
  assert.equal(byId['host-cmd-box'].hidden, false);
  nowMs += 7 * 86400 * 1000 + 1000;
  assert.ok(intervalFn);
  intervalFn();
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-key-warn'].hidden, true);
  section.refresh();
});

test('portal and join-page HTML/JS contain zero maxlength/maxLength', () => {
  const dirs = [
    new URL('../../portal/', import.meta.url),
    new URL('../../join-page/', import.meta.url),
  ];
  const walk = (dirURL) => {
    const out = [];
    for (const ent of fs.readdirSync(dirURL, { withFileTypes: true })) {
      const child = new URL(ent.name + (ent.isDirectory() ? '/' : ''), dirURL);
      if (ent.isDirectory()) out.push(...walk(child));
      else if (/\.(html|js|mjs)$/i.test(ent.name)) out.push(child);
    }
    return out;
  };
  let checked = 0;
  for (const d of dirs) {
    const files = walk(d);
    assert.ok(files.length > 0, `expected HTML/JS files in ${d.pathname}`);
    for (const f of files) {
      checked++;
      const src = fs.readFileSync(f, 'utf8');
      assert.doesNotMatch(src, /\bmaxlength\b/i, `${f.pathname} must not use maxlength/maxLength`);
    }
  }
  assert.ok(checked >= 5);
});

test('createPenCodeSection gates on admin+pen_code_supported, manages lifecycle, and enforces press-twice leak containment', async () => {
  const ids = [
    'pen-code-card', 'pen-code-title', 'pen-code-badge', 'pen-code-intro',
    'pen-code-closed', 'pen-code-open-form', 'pen-code-ttl', 'pen-code-max-uses',
    'pen-code-open-btn', 'pen-code-closed-cap',
    'pen-code-open', 'pen-code-meta', 'pen-code-cap-note', 'pen-code-restart-note',
    'pen-code-active-wrap', 'pen-code-qr', 'pen-code-url', 'pen-code-copy-url',
    'pen-code-extend-ttl', 'pen-code-extend-btn', 'pen-code-rotate-btn', 'pen-code-close-btn',
    'pen-code-leak', 'pen-code-leak-summary', 'pen-code-leak-skipped', 'pen-code-revoke-btn',
    'pen-code-info', 'pen-code-err',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  byId['pen-code-qr'].removeAttribute = () => {};
  byId['pen-code-ttl'].value = '24h';
  byId['pen-code-max-uses'].value = '5';
  byId['pen-code-extend-ttl'].value = '7d';

  let me = { is_admin: false, pen_code_supported: false };
  let isWork = false;
  const apiCalls = [];
  let serverState = {
    open: false,
    members_used: 2,
    members_max: 25,
    devices_used: 4,
    devices_max: 50,
    remaining_capacity: 23,
    capacity_bottleneck: 'member_cap',
  };

  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    if (method === 'GET' && path === '/admin/pen-code') return serverState;
    if (method === 'POST' && path === '/admin/pen-code') {
      serverState = {
        open: true,
        id: 7,
        code: 'k7m4-p9x2-q3w8',
        short_join: 'bobo/k7m4-p9x2-q3w8',
        url: 'https://bobo.gate.hogman.network/join#c=k7m4-p9x2-q3w8',
        qr_svg: '<svg/>',
        expires_at: 1_700_100_000,
        use_count: 2,
        max_uses: body.max_uses,
        members_used: 4,
        members_max: 500,
        devices_used: 499,
        devices_max: 500,
        remaining_capacity: 1,
        capacity_bottleneck: 'device_cap',
        removable_handles: ['bob', 'carol'],
        skipped_admin_handles: ['dave'],
      };
      return serverState;
    }
    if (method === 'POST' && path === '/admin/pen-code/extend') {
      serverState = { ...serverState, expires_at: 1_700_700_000 };
      return serverState;
    }
    if (method === 'DELETE' && path === '/admin/pen-code') {
      serverState = {
        open: false,
        members_used: 4,
        members_max: 500,
        devices_used: 499,
        devices_max: 500,
        remaining_capacity: 1,
        capacity_bottleneck: 'device_cap',
        recent_closed: {
          id: 7,
          closed_at: 1_700_050_000,
          close_reason: 'manual',
          use_count: 2,
          removable_handles: ['bob', 'carol'],
          skipped_admin_handles: ['dave'],
        },
      };
      return serverState;
    }
    if (method === 'POST' && path === '/admin/pen-code/revoke-members') {
      serverState = {
        open: false,
        members_used: 2,
        members_max: 500,
        devices_used: 497,
        devices_max: 500,
        remaining_capacity: 3,
        capacity_bottleneck: 'device_cap',
      };
      return { pen_code_id: body.pen_code_id, closed: true, removed: ['bob', 'carol'], skipped: ['dave'] };
    }
    throw new Error(`unexpected api call ${method} ${path}`);
  };

  let auditRefreshes = 0;
  let memberRevokes = 0;
  const copied = [];
  const pressTwice = createPressTwice({ setTimer: () => 1, clearTimer() {} });
  const section = createPenCodeSection({
    doc,
    api,
    pressTwice,
    clipboard: { writeText: async t => copied.push(t) },
    getMe: () => me,
    getIsWork: () => isWork,
    onAuditChanged: () => { auditRefreshes += 1; },
    onMembersRevoked: async () => { memberRevokes += 1; },
  });

  // 1. Non-admin (or rollout skew where pen_code_supported is absent) makes ZERO API calls and stays hidden.
  await section.load();
  assert.equal(apiCalls.length, 0);
  assert.equal(byId['pen-code-card'].hidden, true);

  me = { is_admin: true, pen_code_supported: false };
  await section.load();
  assert.equal(apiCalls.length, 0);
  assert.equal(byId['pen-code-card'].hidden, true);

  // 2. Admin with pen_code_supported loads Off state.
  me = { is_admin: true, pen_code_supported: true };
  await section.load();
  assert.equal(apiCalls.length, 1);
  assert.equal(byId['pen-code-card'].hidden, false);
  assert.equal(byId['pen-code-closed'].hidden, false);
  assert.equal(byId['pen-code-open'].hidden, true);
  assert.equal(byId['pen-code-badge'].textContent, 'Off');

  // 3. Invalid max_uses shows client error without hitting API.
  byId['pen-code-max-uses'].value = '500';
  await byId['pen-code-open-form'].onsubmit({ preventDefault() {} });
  assert.equal(byId['pen-code-err'].hidden, false);
  assert.equal(apiCalls.length, 1);

  // 4. Turning on group pen code shows QR, link, device-cap bottleneck note, and leak panel.
  byId['pen-code-max-uses'].value = '5';
  await byId['pen-code-open-form'].onsubmit({ preventDefault() {} });
  assert.deepEqual(apiCalls[1], { method: 'POST', path: '/admin/pen-code', body: { ttl: '24h', max_uses: 5 } });
  assert.equal(byId['pen-code-badge'].textContent, 'Active');
  assert.equal(byId['pen-code-url'].textContent, 'https://bobo.gate.hogman.network/join#c=k7m4-p9x2-q3w8');
  assert.match(byId['pen-code-meta'].textContent, /^2 of 5 used · Expires /);
  assert.equal(byId['pen-code-cap-note'].hidden, false);
  assert.match(byId['pen-code-cap-note'].textContent, /499\/500 devices used/);
  assert.equal(byId['pen-code-leak'].hidden, false);
  assert.match(byId['pen-code-leak-summary'].textContent, /bob, carol/);
  assert.match(byId['pen-code-leak-skipped'].textContent, /dave/);
  assert.equal(byId['pen-code-revoke-btn'].textContent, 'Turn off & remove 2 members');

  // Single Copy link button flashes inline 'Copied' feedback cleanly.
  await byId['pen-code-copy-url'].onclick();
  assert.deepEqual(copied, ['https://bobo.gate.hogman.network/join#c=k7m4-p9x2-q3w8']);
  assert.equal(byId['pen-code-copy-url'].textContent, 'Copied');

  // 5. Extend time and press-twice Replace code.
  await byId['pen-code-extend-btn'].onclick();
  assert.deepEqual(apiCalls[2], { method: 'POST', path: '/admin/pen-code/extend', body: { ttl: '7d' } });

  await byId['pen-code-rotate-btn'].onclick();
  assert.equal(apiCalls.length, 3, 'first click on Replace code must only arm');
  assert.equal(byId['pen-code-rotate-btn'].textContent, 'Replace? Old link stops working now');
  await byId['pen-code-rotate-btn'].onclick();
  assert.deepEqual(apiCalls[3], { method: 'POST', path: '/admin/pen-code', body: { ttl: '7d', max_uses: 5 } });

  // 6. Turn off code keeps post-close leak containment visible via recent_closed.
  await byId['pen-code-close-btn'].onclick();
  assert.deepEqual(apiCalls[4], { method: 'DELETE', path: '/admin/pen-code', body: undefined });
  assert.equal(byId['pen-code-badge'].textContent, 'Off');
  assert.equal(byId['pen-code-leak'].hidden, false);
  assert.equal(byId['pen-code-revoke-btn'].textContent, 'Remove 2 members');

  // 7. Leak containment requires press-twice confirmation before POST /admin/pen-code/revoke-members.
  await byId['pen-code-revoke-btn'].onclick();
  assert.equal(apiCalls.length, 5, 'first click on Remove members must arm without calling API');
  assert.match(byId['pen-code-revoke-btn'].textContent, /Remove 2 members permanently\? \(bob, carol\)/);
  await byId['pen-code-revoke-btn'].onclick();
  assert.deepEqual(apiCalls[5], { method: 'POST', path: '/admin/pen-code/revoke-members', body: { pen_code_id: 7 } });
  assert.equal(memberRevokes, 1);
  assert.equal(byId['pen-code-leak'].hidden, true);
  assert.ok(auditRefreshes >= 4);

  // 8. Restart-hidden notice hides QR/URL while keeping status open.
  serverState = {
    open: true,
    id: 8,
    code_hidden_after_restart: true,
    expires_at: 1_700_800_000,
    use_count: 1,
    max_uses: 10,
    members_used: 3,
    members_max: 25,
    devices_used: 5,
    devices_max: 50,
    remaining_capacity: 9,
    capacity_bottleneck: 'pen_code_cap',
  };
  await section.load();
  assert.equal(byId['pen-code-restart-note'].hidden, false);
  assert.equal(byId['pen-code-active-wrap'].hidden, true);

  // 9. Persistent active-code banner + clear sidebar pills (ACTIVE / RENEW) without solo-owner false alerts.
  const ovDom = makeFakeDoc([
    'overview-pen-code-badge', 'nav-sites-count', 'nav-devices-count',
    'nav-members-count', 'nav-invite-live', 'nav-settings-renew',
  ]);
  renderOverview(ovDom.doc, {
    me: { is_admin: true, is_owner: true, owners: 1, devices: [{ id: 1 }], billing: { state: 'active' } },
    herd: { q: '', total: 3, unfilteredTotal: 3 },
    cachedSites: [{ name: 'blog.demo.pens.example.com' }],
    cachedAdminDevices: [{ id: 1 }, { id: 2 }],
    penCodeView: serverState,
    isWork: false,
    activeView: 'sites',
  });
  assert.equal(ovDom.byId['overview-pen-code-badge'].hidden, false);
  assert.equal(ovDom.byId['nav-invite-live'].hidden, false);
  assert.equal(ovDom.byId['nav-settings-renew'].hidden, true, 'solo owner with healthy billing must not show RENEW pill');
  assert.equal(ovDom.byId['nav-sites-count'].textContent, '1');
  assert.equal(ovDom.byId['nav-devices-count'].textContent, '2');
  assert.equal(ovDom.byId['nav-members-count'].textContent, '3');
  assert.match(ovDom.byId['overview-pen-code-badge'].textContent, /Group pen code is active.*1 of 10 used.*Expires /);

  // Banner hides while already viewing People (#members, where group code lives), while ACTIVE pill remains on the sidebar tab.
  renderOverview(ovDom.doc, {
    me: { is_admin: true, is_owner: true, owners: 1, devices: [{ id: 1 }], billing: { state: 'grace' } },
    herd: { q: '', total: 3, unfilteredTotal: 3 },
    cachedSites: [],
    cachedAdminDevices: [],
    penCodeView: serverState,
    isWork: true,
    activeView: 'members',
  });
  assert.equal(ovDom.byId['overview-pen-code-badge'].hidden, true, 'active-code banner hides while on People tab');
  assert.equal(ovDom.byId['nav-invite-live'].hidden, false);
  assert.equal(ovDom.byId['nav-settings-renew'].hidden, false, 'billing grace period shows RENEW pill on Settings');

  renderOverview(ovDom.doc, {
    me: { is_admin: true, is_owner: true, owners: 1, devices: [{ id: 1 }], billing: { state: 'active' } },
    herd: { q: '', total: 3, unfilteredTotal: 3 },
    cachedSites: [],
    cachedAdminDevices: [],
    penCodeView: serverState,
    isWork: true,
    activeView: 'devices',
  });
  assert.match(ovDom.byId['overview-pen-code-badge'].textContent, /Team join code is active.*1 of 10 used.*Expires /);

  // 10. Herd shows pen-code provenance badge and Audit renders pen_code.* labels + warn styles.
  const herdDom = makeFakeDoc(['herd-err', 'herd-count', 'herd-more', 'herd-q', 'herd-form', 'members', 'solo-owner']);
  const herd = createHerdSection({
    doc: herdDom.doc,
    api: async () => ({
      total: 1,
      members: [{ id: 2, handle: 'bob', role: 'member', status: 'active', devices: 1, pen_code_id: 7 }],
    }),
    pressTwice,
    getMe: () => ({ is_admin: true, is_owner: true, owners: 1, member: { id: 1 } }),
    getIsWork: () => true,
    onAfterKick: () => {},
    onAuditChanged: () => {},
    onOverviewChanged: () => {},
  });
  await herd.load(false);
  const rowText = JSON.stringify(herdDom.byId.members.children);
  assert.ok(rowText.includes('joined via join code'), 'Work Herd row must show joined via join code tag');

  const auditDom = makeFakeDoc(['audit-err', 'audit-list', 'audit-count', 'audit-empty', 'audit-more', 'audit-refresh']);
  const audit = createAuditSection({
    doc: auditDom.doc,
    api: async () => [
      { action: 'pen_code.open', actor: 'alice', target: 'pen_code#7', at: 1_700_000_000 },
      { action: 'pen_code.auto_close', actor: 'system', target: 'pen_code#7', at: 1_700_000_010 },
      { action: 'pen_code.brute_force_alert', actor: 'system', target: 'bobo.pens.example.com', at: 1_700_000_020 },
    ],
    getIsWork: () => false,
  });
  await audit.load();
  const tags = auditDom.byId['audit-list'].children.map(row => row.children[0].children[0].children[0]);
  assert.equal(tags[0].textContent, 'pen code opened');
  assert.equal(tags[0].className, 'tag');
  assert.equal(tags[1].textContent, 'pen code auto-closed');
  assert.equal(tags[1].className, 'tag warn');
  assert.equal(tags[2].textContent, 'failed pen-code burst');
  assert.equal(tags[2].className, 'tag warn');
});

test('initPortal auto-refreshes directory on focus/visibility and poll without clobbering active edits', async () => {
  const byId = {};
  const docListeners = new Map();
  const winListeners = new Map();
  let dirBusy = false;
  const doc = {
    visibilityState: 'visible',
    documentElement: { dataset: {} },
    getElementById: id => (byId[id] ||= new FakeNode('div', id)),
    createElement: tag => new FakeNode(tag),
    createTextNode: text => ({ textContent: String(text) }),
    querySelectorAll: () => [],
    querySelector: sel => (dirBusy && sel.includes('#directory') ? { busy: true } : null),
    addEventListener: (ev, fn) => docListeners.set(ev, fn),
    removeEventListener: ev => docListeners.delete(ev),
  };
  const win = {
    addEventListener: (ev, fn) => winListeners.set(ev, fn),
    removeEventListener: ev => winListeners.delete(ev),
  };

  let now = 10000;
  let intervalFn = null;
  let clearedId = null;
  let dirRenderCount = 0;
  const directoryNode = doc.getElementById('directory');
  const origReplace = directoryNode.replaceChildren.bind(directoryNode);
  directoryNode.replaceChildren = (...args) => {
    dirRenderCount++;
    return origReplace(...args);
  };

  let sitesResp = [
    { name: 'blog.bobo.pens.example.com', short_name: 'blog', member: 'alice', online: true, can_manage: true },
  ];
  const meResp = {
    zone: 'bobo.pens.example.com',
    member: { id: 1, handle: 'alice' },
    this_device: { id: 1, name: 'laptop', kind: 'personal' },
    devices: [{ id: 1, name: 'laptop', kind: 'personal' }],
    is_admin: false,
    can_invite: false,
    network: { theme: 'personal' },
  };
  const fetches = [];
  const fetchFn = async url => {
    fetches.push(url);
    const body = url === '/api/directory' ? sitesResp : meResp;
    return { ok: true, status: 200, async json() { return body; } };
  };

  const portal = initPortal({
    doc,
    win,
    fetchFn,
    clipboard: { writeText: async () => {} },
    navigate: () => {},
    setIntervalFn: fn => { intervalFn = fn; return 42; },
    clearIntervalFn: id => { clearedId = id; },
    nowFn: () => now,
    autoRefreshIntervalMs: 15000,
    autoRefreshMinGapMs: 2000,
  });

  await portal.load();
  // Allow initial non-awaited loadDirectory() microtasks to settle.
  await new Promise(r => setTimeout(r, 0));
  assert.equal(byId.directory.children.length, 1);
  assert.equal(dirRenderCount, 1);
  assert.equal(typeof intervalFn, 'function');

  // Unchanged poll tick does not re-render #directory DOM.
  now += 15000;
  await intervalFn();
  assert.equal(dirRenderCount, 1, 'unchanged directory should not re-render DOM');

  // New site added from another computer appears automatically on tab focus.
  sitesResp = [
    ...sitesResp,
    { name: 'photos.bobo.pens.example.com', short_name: 'photos', member: 'alice', online: true, can_manage: true },
  ];
  now += 5000;
  winListeners.get('focus')();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(byId.directory.children.length, 2);
  assert.equal(dirRenderCount, 2);

  // Hidden tab skips background poll completely.
  const fetchesBeforeHidden = fetches.length;
  doc.visibilityState = 'hidden';
  await intervalFn();
  assert.equal(fetches.length, fetchesBeforeHidden, 'hidden tab must not poll');

  // Active inline editor / armed Remove defers background re-render until finished.
  sitesResp = [
    ...sitesResp,
    { name: 'notes.bobo.pens.example.com', short_name: 'notes', member: 'alice', online: true, can_manage: true },
  ];
  doc.visibilityState = 'visible';
  dirBusy = true;
  now += 5000;
  docListeners.get('visibilitychange')();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(byId.directory.children.length, 2, 'must not clobber active inline edit');
  assert.equal(dirRenderCount, 2);

  // Once editing ends, the next tick picks up the deferred change immediately.
  dirBusy = false;
  await intervalFn();
  assert.equal(byId.directory.children.length, 3);
  assert.equal(dirRenderCount, 3);

  portal.destroy();
  assert.equal(clearedId, 42);
  assert.equal(docListeners.size, 0);
  assert.equal(winListeners.size, 0);
});

test('portal copy avoids hardware brand lists', () => {
  const brandRe = /\b(Mac mini|Raspberry Pi|mini PC|NAS)\b/i;
  for (const rel of ['../../portal/index.html', '../../portal/js/theme.js', '../../portal/js/host_builder.js']) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
    assert.equal(brandRe.test(src), false, `${rel} should not list specific hardware brands`);
  }
});

test('strict allowlist hash router blocks unknown/secret fragments and restricts regular members from admin views', async () => {
  assert.deepEqual([...PORTAL_VIEWS], ['sites', 'devices', 'members', 'activity', 'settings']);
  const adminMe = { is_admin: true, can_invite: true, devices: [{ id: 1 }] };
  const inviterMe = { is_admin: false, can_invite: true, devices: [{ id: 1 }] };
  const memberMe = { is_admin: false, can_invite: false, devices: [{ id: 1 }] };

  // Valid views and legacy aliases resolve cleanly.
  assert.deepEqual(resolvePortalView('#shared', adminMe), { view: 'sites', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#sites', adminMe), { view: 'sites', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#host', memberMe), { view: 'sites', focusHost: true, focusSection: null });
  assert.deepEqual(resolvePortalView('#share', memberMe), { view: 'sites', focusHost: true, focusSection: null });
  assert.deepEqual(resolvePortalView('#mine', memberMe), { view: 'devices', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#all-devices', adminMe), { view: 'devices', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#people', adminMe), { view: 'members', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#herd', adminMe), { view: 'members', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#invite', adminMe), { view: 'members', focusHost: false, focusSection: 'invite-card' });
  assert.deepEqual(resolvePortalView('#invites', inviterMe), { view: 'members', focusHost: false, focusSection: 'invite-card' });
  assert.deepEqual(resolvePortalView('#pen-code', adminMe), { view: 'members', focusHost: false, focusSection: 'pen-code-card' });
  assert.deepEqual(resolvePortalView('#members', inviterMe), { view: 'members', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#audit', adminMe), { view: 'activity', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#settings', memberMe), { view: 'settings', focusHost: false, focusSection: null });

  // Secret-like or untrusted hashes always fall back to 'sites' (never parsed or echoed).
  for (const bad of ['#k=secret123', '#c=k7m4-p9x2-q3w8', '#d=k7m4-p9x2-q3w8', '#s=k7m4-p9x2-q3w8', '#i=k7m4-p9x2-q3w8', '#__proto__', '#constructor', '#<img src=x>']) {
    assert.deepEqual(resolvePortalView(bad, adminMe), { view: 'sites', focusHost: false, focusSection: null }, `bad hash ${bad}`);
  }

  // Regular member without invite permission falls back to 'sites' and makes zero /api/admin/* calls.
  assert.deepEqual(resolvePortalView('#people', memberMe), { view: 'sites', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#members', memberMe), { view: 'sites', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#invite', memberMe), { view: 'sites', focusHost: false, focusSection: null });
  assert.deepEqual(resolvePortalView('#activity', memberMe), { view: 'sites', focusHost: false, focusSection: null });

  const byId = {};
  const winListeners = new Map();
  const doc = {
    visibilityState: 'visible',
    documentElement: { dataset: {} },
    getElementById: id => (byId[id] ||= new FakeNode('div', id)),
    createElement: tag => new FakeNode(tag),
    createTextNode: text => ({ textContent: String(text) }),
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  const win = {
    addEventListener: (ev, fn) => winListeners.set(ev, fn),
    removeEventListener: ev => winListeners.delete(ev),
  };
  const loc = { hash: '#activity' };
  const fetched = [];
  const portal = initPortal({
    doc,
    win,
    loc,
    fetchFn: async url => {
      fetched.push(url);
      if (url === '/api/directory') return { ok: true, status: 200, async json() { return []; } };
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            zone: 'demo.pens.example.com',
            member: { id: 2, handle: 'bob', role: 'member' },
            this_device: { id: 2, name: 'bob-laptop', kind: 'personal' },
            devices: [{ id: 2, name: 'bob-laptop', kind: 'personal' }],
            is_admin: false,
            is_owner: false,
            can_invite: false,
            billing: { plan: 'personal', state: 'active', paid_until: '2027-01-01T00:00:00Z' },
          };
        },
      };
    },
    clipboard: { writeText: async () => {} },
    navigate: () => {},
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
  });
  await portal.load();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(portal.getActiveView(), 'sites');
  assert.equal(byId['view-sites'].hidden, false);
  assert.equal(byId['view-activity'].hidden, true);
  assert.equal(byId['nav-members'].hidden, true);
  assert.equal(byId['nav-activity'].hidden, true);
  assert.equal(byId['nav-settings'].hidden, false);
  assert.equal(byId['pen-delete'].hidden, true);
  assert.ok(fetched.every(u => !u.startsWith('/api/admin/')), `regular member must not call admin APIs: ${fetched}`);

  // Navigating to #settings shows read-only Pen & plan card while keeping #pen-delete hidden.
  loc.hash = '#settings';
  winListeners.get('hashchange')();
  assert.equal(portal.getActiveView(), 'settings');
  assert.equal(byId['view-settings'].hidden, false);
  assert.equal(byId['pen-delete'].hidden, true);
  assert.ok(byId['settings-kv'].children.some(c => c.textContent && c.textContent.includes('Paid until 2027-01-01')));

  // Settings plan renderer shows Renew now for admins in grace period.
  const planDom = makeFakeDoc(['settings-kv', 'settings-renew-row', 'settings-plan-err']);
  renderSettingsPlan(
    { doc: planDom.doc, api: async () => ({ url: 'https://billing.example.com/renew/1' }), navigate: () => {} },
    {
      zone: 'demo.pens.example.com',
      member: { handle: 'alice', role: 'owner' },
      this_device: { name: 'macbook' },
      is_admin: true,
      is_owner: true,
      owners: 1,
      billing: { plan: 'personal', state: 'grace', can_renew: true, grace_until: '2026-12-31T00:00:00Z' },
    },
  );
  assert.equal(planDom.byId['settings-renew-row'].hidden, false);
  assert.ok(findButton(planDom.byId['settings-renew-row'], 'Renew now'));

  portal.destroy();
});

test('copyToClipboard flashes inline button state, shows auto-dismissing toast, and portal omits redundant Copy code buttons', async () => {
  const { byId, doc } = makeFakeDoc(['copy-toast', 'b1', 'b2']);
  byId['copy-toast'].hidden = true;
  byId.b1.textContent = 'Copy link';
  byId.b2.textContent = 'Copy command';

  const timers = new Map();
  let nextId = 1;
  const cleared = [];
  const opts = {
    setTimer: (fn, ms) => {
      const id = nextId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimer: id => {
      cleared.push(id);
      timers.delete(id);
    },
  };

  let copied = '';
  const okClip = { writeText: async text => { copied = text; } };
  assert.equal(await copyToClipboard('https://demo.example/join#i=abc', byId.b1, okClip, opts), true);
  assert.equal(copied, 'https://demo.example/join#i=abc');
  assert.equal(byId.b1.textContent, 'Copied');
  assert.equal(byId['copy-toast'].hidden, false);
  assert.equal(byId['copy-toast'].textContent, 'Copied to clipboard');
  assert.equal(byId['copy-toast'].classList.contains('is-error'), false);
  assert.equal(timers.get(1).ms, 1600);
  assert.equal(timers.get(2).ms, 2000);

  // Rapid double-click on b1 preserves its original 'Copy link' label and cancels prior timers.
  assert.equal(await copyToClipboard('https://demo.example/join#i=abc', byId.b1, okClip, opts), true);
  assert.deepEqual(cleared, [1, 2]);
  assert.equal(byId.b1.textContent, 'Copied');

  // Repeat copy on a second button cancels the active toast timer and flashes b2 too.
  assert.equal(await copyToClipboard('~/hogman join demo/abc', byId.b2, okClip, opts), true);
  assert.deepEqual(cleared, [1, 2, 4]);
  assert.equal(byId.b2.textContent, 'Copied');
  assert.equal(byId['copy-toast'].hidden, false);

  // Firing timers restores original labels and dismisses/clears the toast.
  timers.get(3).fn();
  assert.equal(byId.b1.textContent, 'Copy link');
  timers.get(5).fn();
  assert.equal(byId.b2.textContent, 'Copy command');
  timers.get(6).fn();
  assert.equal(byId['copy-toast'].hidden, true);
  assert.equal(byId['copy-toast'].textContent, '');

  // Clipboard error shows an error toast without mutating the button text.
  const failClip = { writeText: async () => { throw new Error('denied'); } };
  assert.equal(await copyToClipboard('secret', byId.b1, failClip, opts), false);
  assert.equal(byId.b1.textContent, 'Copy link');
  assert.equal(byId['copy-toast'].hidden, false);
  assert.equal(byId['copy-toast'].textContent, 'Copy failed');
  assert.equal(byId['copy-toast'].classList.contains('is-error'), true);
  timers.get(7).fn();
  assert.equal(byId['copy-toast'].hidden, true);
  assert.equal(byId['copy-toast'].classList.contains('is-error'), false);

  // Portal HTML contains the live status toast, 5-tab Shared/People IA (no detached Invite tab or host toggle/close), and omits removed drawers/dots/redundant copy controls.
  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  assert.match(html, /id="copy-toast"[^>]*role="status"[^>]*aria-live="polite"[^>]*hidden/);
  assert.match(html, /id="nav-invite-live"/);
  assert.match(html, /id="nav-settings-renew"/);
  for (const removedId of [
    'view-invite', 'nav-invite', 'toggle-host-btn', 'close-host-btn',
    'invite-copy-code', 'copy-device-code', 'device-cli-wrap',
    'pen-code-copy-code', 'pen-code-cli', 'pen-code-copy-cli',
    'nav-members-dot', 'nav-settings-dot',
    'toggle-pen-code-btn', 'toggle-invite-btn',
    'close-pen-code-card', 'close-invite-card',
  ]) {
    assert.doesNotMatch(html, new RegExp(`id="${removedId}"`), `removed element #${removedId} still in index.html`);
  }
});

test('pen code meta and overview banner default omitted use_count (Go omitempty 0) to 0', async () => {
  const freshView = {
    open: true,
    id: 9,
    code: 'k7m4-p9x2-q3w8',
    short_join: 'demo/k7m4-p9x2-q3w8',
    url: 'https://demo.gate.hogman.network/join#c=k7m4-p9x2-q3w8',
    qr_svg: '<svg/>',
    expires_at: 1_700_100_000,
    max_uses: 10,
  };
  const penIds = [
    'pen-code-card', 'pen-code-title', 'pen-code-badge', 'pen-code-intro',
    'pen-code-closed', 'pen-code-closed-cap', 'pen-code-open-form', 'pen-code-ttl',
    'pen-code-max-uses', 'pen-code-open-btn', 'pen-code-open', 'pen-code-meta',
    'pen-code-cap-note', 'pen-code-restart-note', 'pen-code-active-wrap',
    'pen-code-qr', 'pen-code-url', 'pen-code-copy-url', 'pen-code-extend-btn', 'pen-code-rotate-btn',
    'pen-code-close-btn', 'pen-code-leak', 'pen-code-leak-summary',
    'pen-code-leak-skipped', 'pen-code-revoke-btn', 'pen-code-err',
  ];
  const { byId, doc } = makeFakeDoc(penIds);
  byId['pen-code-qr'].removeAttribute = () => {};
  const section = createPenCodeSection({
    doc,
    api: async () => freshView,
    pressTwice: createPressTwice({ setTimer: () => 1, clearTimer() {} }),
    clipboard: { writeText: async () => {} },
    getMe: () => ({ is_admin: true, pen_code_supported: true }),
    getIsWork: () => false,
  });
  await section.load();
  assert.match(byId['pen-code-meta'].textContent, /^0 of 10 used /);
  assert.doesNotMatch(byId['pen-code-meta'].textContent, /undefined/);

  const ov = makeFakeDoc([
    'nav-sites-count', 'nav-devices-count', 'nav-members-count',
    'nav-invite-live', 'overview-pen-code-badge', 'nav-settings-renew',
  ]);
  renderOverview(ov.doc, {
    me: { is_admin: true, devices: [] },
    cachedSites: [],
    isWork: false,
    penCodeView: freshView,
  });
  assert.match(ov.byId['overview-pen-code-badge'].textContent, /0 of 10 used/);
  assert.doesNotMatch(ov.byId['overview-pen-code-badge'].textContent, /undefined/);
});

test('formatAuditDetail and createAuditSection format raw Unix expires_at timestamps into readable dates', async () => {
  const formatted = formatAuditDetail('max_uses=10 expires_at=1796482843');
  assert.ok(formatted.startsWith('max_uses=10 expires '), `unexpected formatted detail: ${formatted}`);
  assert.doesNotMatch(formatted, /1796482843/);
  assert.equal(formatAuditDetail('role=member'), 'role=member');

  const { byId, doc } = makeFakeDoc(['audit-list', 'audit-count', 'audit-empty', 'audit-more', 'audit-refresh', 'audit-err']);
  const audit = createAuditSection({
    doc,
    api: async () => [
      { id: 1, at: 1796396400, actor: 'alice', action: 'pen_code.open', target: 'pen_code#1', detail: 'max_uses=10 expires_at=1796482843' },
    ],
  });
  await audit.load();
  const rowJSON = JSON.stringify(byId['audit-list'].children);
  assert.ok(rowJSON.includes('max_uses=10 expires '), `expected formatted expires timestamp in row: ${rowJSON}`);
  assert.ok(!rowJSON.includes('1796482843'), `raw Unix epoch leaked into rendered audit row: ${rowJSON}`);
});

test('closed pen-code card hides headroom note when remaining_capacity >= 100 and shows tight device/member caps', async () => {
  const penIds = [
    'pen-code-card', 'pen-code-title', 'pen-code-badge', 'pen-code-intro',
    'pen-code-closed', 'pen-code-closed-cap', 'pen-code-open-form', 'pen-code-ttl',
    'pen-code-max-uses', 'pen-code-open-btn', 'pen-code-open', 'pen-code-meta',
    'pen-code-cap-note', 'pen-code-restart-note', 'pen-code-active-wrap',
    'pen-code-qr', 'pen-code-url', 'pen-code-copy-url', 'pen-code-extend-btn',
    'pen-code-rotate-btn', 'pen-code-close-btn', 'pen-code-leak', 'pen-code-leak-summary',
    'pen-code-leak-skipped', 'pen-code-revoke-btn', 'pen-code-err',
  ];
  const { byId, doc } = makeFakeDoc(penIds);
  byId['pen-code-qr'].removeAttribute = () => {};
  let mockView = null;
  const sec = createPenCodeSection({
    doc,
    api: async () => mockView,
    getMe: () => ({ is_admin: true, pen_code_supported: true }),
    getIsWork: () => false,
  });

  // 1. 495 remaining (>= 100 max_uses input cap): stay hidden even with device_cap bottleneck!
  mockView = {
    open: false,
    remaining_capacity: 495,
    capacity_bottleneck: 'device_cap',
    devices_used: 5,
    devices_max: 500,
    members_used: 3,
    members_max: 500,
  };
  await sec.load();
  assert.equal(byId['pen-code-closed-cap'].hidden, true);
  assert.equal(byId['pen-code-closed-cap'].textContent, '');

  // 2. Tight device cap (< 100): show device headroom note.
  mockView = {
    open: false,
    remaining_capacity: 7,
    capacity_bottleneck: 'device_cap',
    devices_used: 5,
    devices_max: 12,
    members_used: 3,
    members_max: 6,
  };
  await sec.load();
  assert.equal(byId['pen-code-closed-cap'].hidden, false);
  assert.match(byId['pen-code-closed-cap'].textContent, /Room for up to 7 more joins.*5\/12 devices used/);

  // 3. Tight member cap (< 100): show member headroom note.
  mockView = {
    open: false,
    remaining_capacity: 3,
    capacity_bottleneck: 'member_cap',
    devices_used: 5,
    devices_max: 12,
    members_used: 3,
    members_max: 6,
  };
  await sec.load();
  assert.equal(byId['pen-code-closed-cap'].hidden, false);
  assert.match(byId['pen-code-closed-cap'].textContent, /Room for up to 3 more joins.*3\/6 members used/);

  // 4. Full (remaining_capacity === 0): show full message.
  mockView = {
    open: false,
    remaining_capacity: 0,
    capacity_bottleneck: 'member_cap',
    devices_used: 6,
    devices_max: 12,
    members_used: 6,
    members_max: 6,
  };
  await sec.load();
  assert.equal(byId['pen-code-closed-cap'].hidden, false);
  assert.match(byId['pen-code-closed-cap'].textContent, /reached its member or device limit/);
});

test('createApiClient defaults JSON header on bodyless POST/PATCH and AUDIT_ACTION_LABELS resists prototype keys', async () => {
  const seen = [];
  const api = createApiClient(async (url, init) => {
    seen.push({ url, init });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  });
  await api('POST', '/admin/members/bob/resume');
  assert.equal(seen[0].init.headers['Content-Type'], 'application/json');
  assert.equal(seen[0].init.body, '{}');

  const { byId, doc } = makeFakeDoc(['audit-list', 'audit-count', 'audit-empty', 'audit-more', 'audit-refresh', 'audit-err']);
  const audit = createAuditSection({
    doc,
    api: async () => [{ id: 1, at: 1796396400, actor: 'sys', action: 'constructor', target: 'x' }],
  });
  await audit.load();
  const rowJSON = JSON.stringify(byId['audit-list'].children);
  assert.ok(rowJSON.includes('"constructor"'), 'Object.prototype keys must render as raw action name, not function string');
  assert.ok(!rowJSON.includes('function Object'), 'must not resolve Object.prototype.constructor');
});

test('createInvitesSection clears active invite reveal when revoked and applyWorkTheme updates favicon', async () => {
  const ids = [
    'invites', 'invites-title', 'invite-err', 'invite-form', 'invite-note',
    'invite-make', 'invite-new', 'invite-qr', 'invite-link', 'invite-exp', 'invite-copy',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  let openInvites = [];
  const api = async (method, path) => {
    if (method === 'POST' && path === '/invites') {
      const inv = { id: 42, state: 'open', note: 'Bob', expires_at: 1_800_000_000, url: 'https://demo.gate.hogman.network/join#i=abcd-efgh-jkmn', qr_svg: '<svg/>' };
      openInvites = [inv];
      return inv;
    }
    if (method === 'DELETE' && path === '/invites/42') {
      openInvites = [];
      return {};
    }
    return openInvites;
  };
  const inv = createInvitesSection({
    doc,
    api,
    pressTwice: createPressTwice({ setTimer: () => 1, clearTimer() {} }),
    clipboard: { writeText: async () => {} },
    getMe: () => ({ is_admin: true }),
  });
  byId['invite-note'].value = 'Bob';
  await byId['invite-form'].onsubmit({ preventDefault() {} });
  assert.equal(byId['invite-new'].hidden, false);
  assert.match(byId['invite-link'].textContent, /#i=abcd-efgh-jkmn/);

  const revokeBtn = byId.invites.children[0].children.find(c => c.tag === 'button');
  await revokeBtn.onclick(); // arm
  await revokeBtn.onclick(); // confirm
  assert.equal(byId['invite-new'].hidden, true, 'revoking displayed invite must hide #invite-new');
  assert.equal(byId['invite-link'].textContent, '');

  // applyWorkTheme updates favicon links to /work-favicon.svg and applies work theme dataset.
  const workDoc = makeFakeDoc(['brand-name', 'brand-tag', 'foot-links', 'foot-tagline']).doc;
  workDoc.documentElement = { dataset: {} };
  const iconLink = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; } };
  workDoc.querySelector = () => null;
  workDoc.querySelectorAll = sel => (sel === 'link[rel="icon"]' ? [iconLink] : []);
  applyWorkTheme(workDoc);
  assert.equal(workDoc.documentElement.dataset.theme, 'work');
  assert.equal(iconLink.attrs.href, '/work-favicon.svg');
  assert.equal(iconLink.attrs.type, 'image/svg+xml');
});

test('createHerdSection handles 1-step role selector, inline confirm/cancel bar, direct owner kick, and search threshold', async () => {
  const ids = ['members', 'herd-count', 'herd-more', 'herd-err', 'herd-q', 'herd-form', 'solo-owner'];
  const { byId, doc } = makeFakeDoc(ids);
  let ownersRefreshed = 0;
  let afterKickCount = 0;
  let clearedTimers = 0;
  const scheduled = [];
  const apiCalls = [];
  const me = { member: { id: 1, handle: 'owner' }, is_owner: true, owners: 1 };
  let herdResp = { total: 0 };
  const herd = createHerdSection({
    doc,
    api: async (method, path, body) => {
      apiCalls.push({ method, path, body });
      if (method === 'GET' && path.startsWith('/admin/herd')) {
        return herdResp;
      }
      return {};
    },
    getMe: () => me,
    getIsWork: () => false,
    onAfterKick() { afterKickCount++; },
    onAuditChanged() {},
    onOverviewChanged() {},
    onOwnersChanged() { ownersRefreshed++; },
    setTimerFn(fn) {
      const id = scheduled.length + 1;
      scheduled.push({ id, fn });
      return id;
    },
    clearTimerFn(id) {
      if (id != null) clearedTimers++;
    },
  });

  // Null/omitted r.members must not throw TypeError, and search bar stays hidden under threshold.
  await herd.load(false);
  assert.equal(byId.members.children.length, 0);
  assert.equal(byId['herd-form'].hidden, true, 'search bar must stay hidden below 10 members');

  // 1-step direct Member -> Owner promotion uses inline Confirm / Cancel bar (never stuffed into button label).
  herdResp = {
    total: 2,
    members: [
      { id: 1, handle: 'owner', role: 'owner', status: 'active', devices: 1 },
      { id: 2, handle: 'bob', role: 'member', status: 'active', devices: 1 },
    ],
  };
  await herd.load(false);
  assert.equal(byId['herd-form'].hidden, true, 'search bar hidden for 2-person pen');

  const bobRow = byId.members.children[1];
  const drawer = bobRow.querySelector('.member-drawer');
  const roleSeg = drawer.querySelector('.role-seg');
  assert.deepEqual(
    roleSeg.children.map(b => b.textContent),
    ['Member', 'Admin', 'Owner'],
    'role selector exposes all 3 roles in 1 step',
  );
  assert.ok(drawer.querySelector('.role-hint').textContent.includes('Owner:'), '1-line role scope summary present');

  const ownerRoleBtn = roleSeg.children[2];
  const confirmBox = drawer.querySelector('.drawer-confirm');
  assert.equal(confirmBox.hidden, true);

  // Clicking Owner opens inline confirm bar without mutating the Owner button label or calling API.
  await ownerRoleBtn.onclick();
  assert.equal(ownerRoleBtn.textContent, 'Owner', 'button label must never be replaced by a warning paragraph');
  assert.equal(confirmBox.hidden, false);
  assert.match(confirmBox.querySelector('.drawer-confirm-text').textContent, /Owners can do everything you can/);
  const callsBeforeCancel = apiCalls.length;
  confirmBox.querySelector('.drawer-confirm-cancel').onclick();
  assert.equal(confirmBox.hidden, true, 'Cancel dismisses inline confirm bar');
  assert.equal(apiCalls.length, callsBeforeCancel, 'Cancel makes zero API calls');

  // Re-open and Confirm -> promotes bob directly from member to owner in 1 API call and restores focus.
  await ownerRoleBtn.onclick();
  const goPromote = confirmBox.querySelector('.drawer-confirm-go');
  goPromote.focus();
  await goPromote.onclick();
  assert.equal(apiCalls[apiCalls.length - 1].path, '/admin/members/bob/role');
  assert.deepEqual(apiCalls[apiCalls.length - 1].body, { role: 'owner' });
  assert.equal(me.owners, 2);
  assert.equal(byId['solo-owner'].hidden, true, 'solo-owner banner hides once 2nd owner exists');
  assert.equal(ownersRefreshed, 1);
  assert.equal(doc.activeElement.className, 'link manage-btn', 'redraw() must restore focus to .manage-btn');

  // Now bob is an owner: owner can directly Kick bob via inline Confirm / Cancel bar without demoting first.
  const bobOwnerRow = byId.members.children[1];
  const bobOwnerDrawer = bobOwnerRow.querySelector('.member-drawer');
  const kickBtn = bobOwnerDrawer.querySelector('.drawer-access').children.find(c => c.textContent === 'Kick');
  kickBtn.onclick();
  const kickConfirm = bobOwnerDrawer.querySelector('.drawer-confirm');
  assert.equal(kickConfirm.hidden, false);
  assert.match(kickConfirm.querySelector('.drawer-confirm-text').textContent, /permanently retires/);
  await kickConfirm.querySelector('.drawer-confirm-go').onclick();
  assert.equal(apiCalls[apiCalls.length - 1].path, '/admin/members/bob/kick');
  assert.equal(me.owners, 1);
  assert.equal(byId['solo-owner'].hidden, false, 'solo-owner banner reappears after kicking 2nd owner');
  assert.equal(afterKickCount, 1);

  // Search bar becomes visible once a pen reaches HERD_SEARCH_MIN_MEMBERS (10+).
  herdResp = {
    total: HERD_SEARCH_MIN_MEMBERS,
    members: [{ id: 1, handle: 'owner', role: 'owner', status: 'active', devices: 1 }],
  };
  await herd.load(false);
  assert.equal(byId['herd-form'].hidden, false, 'search bar shown at 10+ members');

  // Pending search debounce timer is cleared by destroy().
  byId['herd-q'].value = 'bob';
  byId['herd-q'].oninput();
  assert.equal(scheduled.length, 1);
  herd.destroy();
  assert.equal(clearedTimers, 1);
});

test('portal People card declutters top instructions and folds lost-device recovery into collapsible details', () => {
  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  assert.ok(!html.includes('id="herd-intro"'), 'permanent Suspend/Kick intro wall removed from top of People card');
  assert.ok(!html.includes('make them an admin, then an owner'), '2-step admin-then-owner wording removed');
  assert.ok(!html.includes('made an admin first'), 'demote-before-kick caveat removed');
  assert.match(html, /<details[^>]*id="herd-recovery-details"[^>]*>[\s\S]*?<summary[^>]*>Lost every device\?<\/summary>/);
  assert.match(html, /<form[^>]*id="herd-form"[^>]*hidden>/, '#herd-form starts hidden until 10+ members');
});

test('portal transitions to renew_only on background refresh, focuses always-visible #host, and clears used/closed device links', async () => {
  const ids = [
    'whoami', 'hello', 'sidebar', 'nav-backdrop', 'nav-toggle', 'nav-links',
    'nav-sites', 'nav-devices', 'nav-members', 'nav-activity', 'nav-settings',
    'view-sites', 'view-devices', 'view-members', 'view-activity', 'view-settings',
    'sites', 'directory', 'sites-empty', 'sites-err', 'sites-info',
    'host', 'host-name', 'host-target', 'host-cmd', 'host-private',
    'billing-banner', 'overview-pen-code-badge', 'settings-kv', 'settings-renew-row', 'settings-plan-err',
    'pen-delete', 'add-personal', 'add-device-card', 'add-device-close', 'adderr', 'newlink', 'linktext', 'qr', 'expires', 'copy',
    'herd', 'herd-body', 'herd-form', 'herd-q', 'herd-more', 'herd-err', 'herd-count', 'members', 'solo-owner',
    'invite-card', 'invite-form', 'invite-note', 'invite-make', 'invite-err', 'invites', 'invites-title',
    'audit-list', 'audit-count', 'audit-empty', 'audit-more', 'audit-refresh', 'audit-err',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  doc.visibilityState = 'visible';
  doc.querySelector = () => null;
  doc.querySelectorAll = () => [];
  let scrolledHost = 0;
  let focusedName = 0;
  byId.host.scrollIntoView = () => { scrolledHost += 1; };
  byId['host-name'].focus = () => { focusedName += 1; };
  let billingState = 'active';
  const loc = { hash: '#host' };
  const win = {
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({ matches: true }),
    history: { replaceState(_s, _t, url) { loc.hash = url; } },
  };
  let nowVal = 1_700_000_000_000;
  const portal = initPortal({
    doc,
    win,
    loc,
    nowFn: () => nowVal,
    setIntervalFn: () => 1,
    clearIntervalFn() {},
    fetchFn: async url => {
      if (url === '/api/me') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            zone: 'demo.pens.hogman.network',
            member: { id: 1, handle: 'alice', role: 'owner' },
            this_device: { id: 10, name: 'mac' },
            is_admin: true,
            is_owner: true,
            can_invite: true,
            owners: 1,
            devices: [{ id: 10, name: 'mac', kind: 'personal' }],
            pending_device_keys: [],
            billing: { state: billingState, can_renew: true, wake_until: '2026-12-06T00:00:00Z' },
          }),
        };
      }
      return { ok: true, status: 200, json: async () => [] };
    },
  });
  await portal.load();
  assert.equal(byId.host.hidden, false, '#host must always stay visible on Shared view');
  assert.equal(scrolledHost, 1, '#host hash must scroll to #host');
  assert.equal(focusedName, 1, '#host hash must focus #host-name');
  assert.equal(byId.herd.hidden, false, 'admin sees People list inside #view-members');
  assert.equal(byId['invite-card'].hidden, false, 'admin sees Invite someone folded inside #view-members');
  assert.equal(byId.sidebar.inert, true, 'closed mobile sidebar must be inert');

  // Background refresh transitioning to renew_only renders banner and locks down all views.
  billingState = 'renew_only';
  nowVal += 5000;
  await portal.refreshInBackground({ respectGap: false });
  assert.equal(byId['billing-banner'].hidden, false);
  assert.equal(byId['view-sites'].hidden, true);
  assert.equal(byId['nav-sites'].hidden, true);

  // Closing or redeeming #add-device-card clears the secret link and stops its interval.
  let clearedAddTimer = 0;
  let adderNow = 1_700_000_000_000;
  const adder = createDeviceLinkAdder({
    doc,
    api: async () => ({ id: 9, join_link: 'https://demo.gate.hogman.network/join#d=k7m4-p9x2-q3w8', expires_at: 1_800_000_000, join_qr_svg: '<svg/>' }),
    clipboard: { writeText: async () => {} },
    setIntervalFn: () => 77,
    clearIntervalFn(id) { if (id === 77) clearedAddTimer++; },
    now: () => adderNow,
  });
  await adder.add();
  assert.equal(byId.linktext.textContent, 'https://demo.gate.hogman.network/join#d=k7m4-p9x2-q3w8');
  // Pre-mint fetch ignored, post-mint empty pending_device_keys clears redeemed link.
  adder.syncPendingKeys([], { fetchedAt: adderNow - 50 });
  assert.equal(byId['add-device-card'].hidden, false);
  adder.syncPendingKeys([], { fetchedAt: adderNow + 50 });
  assert.equal(byId['add-device-card'].hidden, true, 'redeemed personal device link must auto-clear');
  assert.equal(byId.linktext.textContent, '');
  assert.equal(clearedAddTimer, 1);

  await adder.add();
  byId['add-device-close'].onclick();
  assert.equal(byId['add-device-card'].hidden, true);
  assert.equal(byId.linktext.textContent, '', 'closing add-device card must wipe secret link from DOM');
  assert.equal(clearedAddTimer, 2, 'closing add-device card must stop 15s countdown timer');
});

test('non-admin inviter accesses People invite-card without admin herd and redeemed invites auto-clear', async () => {
  const ids = [
    'whoami', 'hello', 'sidebar', 'nav-backdrop', 'nav-toggle', 'nav-links',
    'nav-sites', 'nav-devices', 'nav-members', 'nav-activity', 'nav-settings',
    'view-sites', 'view-devices', 'view-members', 'view-activity', 'view-settings',
    'sites', 'directory', 'sites-empty', 'sites-err', 'sites-info',
    'host', 'billing-banner', 'overview-pen-code-badge', 'settings-kv', 'settings-renew-row', 'settings-plan-err',
    'pen-delete', 'herd', 'herd-body', 'herd-form', 'herd-q', 'herd-more', 'herd-err', 'herd-count', 'members', 'solo-owner',
    'invite-card', 'pen-code-card',
    'invite-form', 'invite-note', 'invite-make', 'invite-err', 'invite-new',
    'invite-qr', 'invite-link', 'invite-exp', 'invite-copy', 'invites', 'invites-title',
    'audit-list', 'audit-count', 'audit-empty', 'audit-more', 'audit-refresh', 'audit-err',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  doc.visibilityState = 'visible';
  doc.querySelector = () => null;
  doc.querySelectorAll = () => [];
  byId['invite-qr'].removeAttribute = () => {};
  let scrolledInvite = 0;
  byId['invite-card'].scrollIntoView = () => { scrolledInvite += 1; };

  let openInvites = [];
  const fetched = [];
  const loc = { hash: '#invite' };
  const portal = initPortal({
    doc,
    win: { addEventListener() {}, removeEventListener() {} },
    loc,
    setIntervalFn: () => 1,
    clearIntervalFn() {},
    fetchFn: async (url, init) => {
      fetched.push(`${(init && init.method) || 'GET'} ${url}`);
      if (url === '/api/directory') return { ok: true, status: 200, json: async () => [] };
      if (url === '/api/invites' && init && init.method === 'POST') {
        openInvites = [{ id: 55, note: 'Sam', role: 'member', state: 'open', expires_at: 1_800_000_000 }];
        return {
          ok: true,
          status: 201,
          json: async () => ({
            id: 55,
            url: 'https://demo.gate.hogman.network/join#i=k7m4-p9x2-q3w8',
            qr_svg: '<svg/>',
            expires_at: 1_800_000_000,
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          zone: 'demo.pens.hogman.network',
          member: { id: 2, handle: 'bob', role: 'member' },
          this_device: { id: 20, name: 'bob-laptop', kind: 'personal' },
          devices: [{ id: 20, name: 'bob-laptop', kind: 'personal' }],
          pending_device_keys: [],
          invites: openInvites,
          is_admin: false,
          is_owner: false,
          can_invite: true,
          billing: { plan: 'personal', state: 'active', paid_until: '2027-01-01T00:00:00Z' },
        }),
      };
    },
  });

  await portal.load();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(portal.getActiveView(), 'members');
  assert.equal(byId['nav-members'].hidden, false, 'non-admin inviter sees People tab');
  assert.equal(byId['view-members'].hidden, false);
  assert.equal(byId.herd.hidden, true, 'non-admin inviter must not see admin member list');
  assert.equal(byId['invite-card'].hidden, false, 'non-admin inviter sees Invite someone');
  assert.equal(byId['pen-code-card'].hidden, true, 'non-admin inviter must not see group pen code');
  assert.equal(scrolledInvite, 1, '#invite hash scrolls to #invite-card inside People');
  assert.ok(fetched.every(u => !u.includes('/api/admin/')), `non-admin inviter must not call admin endpoints: ${fetched}`);

  // Minting an invite shows #invite-new; when the invite is later redeemed externally, background refresh clears it.
  byId['invite-note'].value = 'Sam';
  await byId['invite-form'].onsubmit({ preventDefault() {} });
  assert.equal(byId['invite-new'].hidden, false);
  assert.equal(byId['invite-link'].textContent, 'https://demo.gate.hogman.network/join#i=k7m4-p9x2-q3w8');
  openInvites = [];
  await portal.refreshInBackground({ respectGap: false });
  assert.equal(byId['invite-new'].hidden, true, 'redeemed one-time invite must auto-clear on refresh');
  assert.equal(byId['invite-link'].textContent, '');
});

test('I-111 createHerdSection shows Needs link + Send device link only for active 0-personal-device members, confirms Owner/Admin, and wipes on close/cancel', async () => {
  const ids = ['members', 'herd-count', 'herd-more', 'herd-err', 'herd-q', 'herd-form', 'solo-owner', 'herd-recovery'];
  const { byId, doc } = makeFakeDoc(ids);
  const apiCalls = [];
  let auditLoads = 0;
  let pendingLoads = 0;
  let isWork = false;
  const copied = [];
  const clipboard = { async writeText(v) { copied.push(v); } };
  let me = { member: { id: 1, handle: 'owner' }, is_owner: true, is_admin: true, owners: 2 };

  const herdResp = {
    total: 6,
    members: [
      { id: 1, handle: 'owner', role: 'owner', status: 'active', devices: 1, personal_devices: 1 },
      { id: 2, handle: 'coowner', role: 'owner', status: 'active', devices: 0, personal_devices: 0 },
      { id: 3, handle: 'zeromem', role: 'member', status: 'active', devices: 0, personal_devices: 0 },
      { id: 4, handle: 'activebot', role: 'member', status: 'active', devices: 1, personal_devices: 1 },
      { id: 5, handle: 'susp', role: 'member', status: 'suspended', devices: 0, personal_devices: 0 },
      { id: 6, handle: 'srvonly', role: 'member', status: 'active', devices: 1, personal_devices: 0 },
    ],
  };

  let nextKeyId = 41;
  const herd = createHerdSection({
    doc,
    api: async (method, path, body) => {
      apiCalls.push({ method, path, body });
      if (method === 'GET' && path.startsWith('/admin/herd')) return herdResp;
      if (method === 'POST' && path.endsWith('/device-link')) {
        const handle = decodeURIComponent(path.split('/')[3]);
        return {
          id: nextKeyId++,
          handle,
          role: handle === 'coowner' ? 'owner' : 'member',
          kind: 'personal',
          join_link: `https://demo.gate.hogman.network/join#d=${handle}-code`,
          join_qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"/>',
          expires_at: 1_800_003_600,
          revoked_previous: 0,
        };
      }
      return {};
    },
    clipboard,
    getMe: () => me,
    getIsWork: () => isWork,
    onAfterKick() {},
    onAuditChanged() { auditLoads++; },
    onPendingKeysChanged() { pendingLoads++; },
    onOverviewChanged() {},
  });

  await herd.load(false);
  const [ownerRow, coOwnerRow, zeroMemRow, activeRow, suspRow, srvOnlyRow] = byId.members.children;

  // Row badges: active 0-personal-device rows get "0 devices · Needs link" (or "0 personal · Needs link" if server-only); others do not.
  assert.equal(coOwnerRow.querySelector('.member-needs-link').textContent, '0 devices \u00b7 Needs link');
  assert.equal(zeroMemRow.querySelector('.member-needs-link').textContent, '0 devices \u00b7 Needs link');
  assert.equal(srvOnlyRow.querySelector('.member-needs-link').textContent, '0 personal \u00b7 Needs link');
  assert.equal(ownerRow.querySelector('.member-needs-link'), null);
  assert.equal(activeRow.querySelector('.member-needs-link'), null);
  assert.equal(suspRow.querySelector('.member-needs-link'), null);

  // Send device link button ONLY present for active 0-personal-device targets.
  assert.ok(coOwnerRow.querySelector('.member-relink-btn'));
  assert.ok(zeroMemRow.querySelector('.member-relink-btn'));
  assert.ok(srvOnlyRow.querySelector('.member-relink-btn'));
  assert.equal(activeRow.querySelector('.member-relink-btn'), null);
  assert.equal(suspRow.querySelector('.member-relink-btn'), null);

  // Regular member: clicking Send device link mints immediately (no extra confirm), renders link, copies, and wipes on notifyKeyCancelled.
  const zeroBtn = zeroMemRow.querySelector('.member-relink-btn');
  await zeroBtn.onclick();
  assert.equal(apiCalls[apiCalls.length - 1].path, '/admin/members/zeromem/device-link');
  const zeroBox = zeroMemRow.querySelector('.drawer-relink');
  assert.equal(zeroBox.hidden, false);
  assert.match(zeroBox.querySelector('.relink-hint').textContent, /Single-use link for zeromem — expires in 1 hour/);
  assert.equal(zeroBox.querySelector('.relink-url').textContent, 'https://demo.gate.hogman.network/join#d=zeromem-code');
  await zeroBox.querySelector('.relink-copy').onclick();
  assert.equal(copied[copied.length - 1], 'https://demo.gate.hogman.network/join#d=zeromem-code');
  assert.equal(auditLoads, 1);
  assert.equal(pendingLoads, 1);

  // Canceling key #41 from Devices clears the open relink card.
  herd.notifyKeyCancelled(41);
  assert.equal(zeroBox.hidden, true);
  assert.equal(zeroBox.children.length, 0);

  // Co-owner target: requires inline Confirm/Cancel first, then mints after Confirm (Work copy check too).
  isWork = true;
  await herd.load(false);
  const coRowWork = byId.members.children[1];
  const coManageBtn = coRowWork.querySelector('.manage-btn');
  coManageBtn.onclick(); // open drawer
  const coRelinkBtn = coRowWork.querySelector('.member-relink-btn');
  const callsBeforeCo = apiCalls.length;
  await coRelinkBtn.onclick();
  const coConfirm = coRowWork.querySelector('.drawer-confirm');
  assert.equal(coConfirm.hidden, false, 'Owner target must require inline Confirm');
  assert.match(coConfirm.querySelector('.drawer-confirm-text').textContent, /Create a 1-hour device link for coowner \(Owner\)\? Anyone with this link joins as coowner\./);
  assert.equal(apiCalls.length, callsBeforeCo, 'must not call API before Confirm');

  await coConfirm.querySelector('.drawer-confirm-go').onclick();
  assert.equal(apiCalls[apiCalls.length - 1].path, '/admin/members/coowner/device-link');
  const coBox = coRowWork.querySelector('.drawer-relink');
  assert.equal(coBox.hidden, false);
  assert.match(coBox.querySelector('.relink-hint').textContent, /Single-use reconnect link for coowner — expires in 1 hour/);

  // Closing the drawer wipes the secret link from DOM immediately.
  coManageBtn.onclick();
  assert.equal(coBox.hidden, true);
  assert.equal(coBox.children.length, 0);

  // Non-owner admin: cannot see Manage or Send device link on Owner/Admin rows, CAN see it on 0-device Member rows.
  me = { member: { id: 9, handle: 'admin1' }, is_owner: false, is_admin: true, owners: 2 };
  await herd.load(false);
  assert.equal(byId.members.children[1].querySelector('.manage-btn'), null, 'admin must not manage co-owner');
  assert.ok(byId.members.children[2].querySelector('.member-relink-btn'), 'admin can send device link for 0-device member');

  // Verify updated "Lost every device?" wording in both Consumer HTML and Work theme.
  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  assert.match(html, /click Manage &rarr; Send device link to reconnect their account/);
  doc.documentElement = { dataset: {} };
  applyWorkTheme(doc);
  assert.match(byId['herd-recovery'].textContent, /open Manage → Send device link to reconnect them/);
});

test('Connect a Machine portal IA renders Add another device and Connect a machine for Members, Admins, and Owners', async () => {
  const roles = [
    { label: 'regular Member', role: 'member', is_admin: false, is_owner: false },
    { label: 'Admin', role: 'admin', is_admin: true, is_owner: false },
    { label: 'Owner', role: 'owner', is_admin: true, is_owner: true },
  ];

  for (const r of roles) {
    const meObj = {
      zone: 'demo.pens.example.com',
      member: { id: 1, handle: 'alice', role: r.role },
      this_device: { id: 1, name: 'laptop', kind: 'personal' },
      devices: [{ id: 1, name: 'laptop', kind: 'personal' }],
      pending_device_keys: [],
      device_key_ttl_seconds: 7 * 86400,
      is_admin: r.is_admin,
      is_owner: r.is_owner,
      can_invite: r.is_admin,
    };

    // #connect hash resolves cleanly for every personal member role.
    assert.deepEqual(
      resolvePortalView('#connect', meObj),
      { view: 'sites', focusHost: true, focusSection: null, hostMode: 'remote' },
      `${r.label} must resolve #connect`,
    );

    const ids = [
      'devices-panel', 'devices', 'devices-count', 'devices-empty', 'devices-err',
      'devices-intro', 'devices-filter-bar', 'devices-q', 'devices-filter', 'devices-refresh',
      'connect-actions', 'connect-personal-desc', 'connect-machine-desc', 'connect-machine',
      'device-card-hint', 'add-device-card', 'add-device-close', 'adderr',
      'pending-keys-wrap', 'pending-keys-title', 'pending-keys', 'pending-keys-err',
      'add-personal', 'newlink', 'qr', 'computer-line', 'linktext', 'copy', 'expires',
    ];
    const { byId, doc } = makeFakeDoc(ids);
    byId['connect-actions'].hidden = true;
    let connectedClicks = 0;
    const section = createDevicesSection({
      doc,
      api: async () => [],
      pressTwice: createPressTwice({ setTimer: () => 1, clearTimer() {} }),
      getMe: () => meObj,
      getIsWork: () => false,
      onConnectMachine: () => { connectedClicks += 1; },
    });
    section.render();
    assert.equal(byId['connect-actions'].hidden, false, `${r.label} must see both connection actions`);
    assert.match(byId['connect-personal-desc'].textContent, /phone, tablet, or another laptop/);
    assert.match(byId['connect-machine-desc'].textContent, /one initial terminal\/SSH command.*browser/i);
    byId['connect-machine'].onclick();
    assert.equal(connectedClicks, 1, `${r.label} Connect a machine button must trigger callback`);
  }

  // Server device (no me.devices) hides #connect-actions.
  {
    const { byId, doc } = makeFakeDoc(['connect-actions']);
    const section = createDevicesSection({
      doc,
      api: async () => [],
      pressTwice: createPressTwice({ setTimer: () => 1, clearTimer() {} }),
      getMe: () => ({ member: { id: 1, handle: 'srv' }, this_device: { id: 9, kind: 'server' } }),
    });
    section.render();
    assert.equal(byId['connect-actions'].hidden, true);
  }

  // Portal end-to-end: clicking #connect-machine as a regular Member navigates to #view-sites
  // and switches #host into Connect a machine mode without making any admin API calls.
  {
    const ids = [
      'whoami', 'hello', 'sidebar', 'nav-backdrop', 'nav-toggle', 'nav-links',
      'nav-sites', 'nav-devices', 'nav-members', 'nav-activity', 'nav-settings',
      'view-sites', 'view-devices', 'view-members', 'view-activity', 'view-settings',
      'sites', 'directory', 'sites-empty', 'sites-err', 'sites-info',
      'host', 'host-step-fields', 'host-name', 'host-target', 'host-cmd', 'host-private',
      'host-remote-cta', 'host-cmd-box', 'host-get-cmd', 'host-mode-hint',
      'devices-panel', 'devices', 'connect-actions', 'connect-personal-desc', 'connect-machine-desc', 'connect-machine',
      'billing-banner', 'overview-pen-code-badge', 'settings-kv', 'settings-renew-row', 'settings-plan-err',
      'pen-delete', 'herd', 'herd-body', 'herd-form', 'herd-q', 'herd-more', 'herd-err', 'herd-count', 'members', 'solo-owner',
      'invite-card', 'invite-form', 'invite-note', 'invite-make', 'invite-err', 'invites', 'invites-title',
      'audit-list', 'audit-count', 'audit-empty', 'audit-more', 'audit-refresh', 'audit-err',
    ];
    const { byId, doc } = makeFakeDoc(ids);
    doc.visibilityState = 'visible';
    doc.querySelector = () => null;
    doc.querySelectorAll = () => [];
    const loc = { hash: '#devices' };
    const fetched = [];
    const portal = initPortal({
      doc,
      win: { addEventListener() {}, removeEventListener() {} },
      loc,
      setIntervalFn: () => 1,
      clearIntervalFn() {},
      fetchFn: async url => {
        fetched.push(url);
        if (url === '/api/directory') return { ok: true, status: 200, json: async () => [] };
        return {
          ok: true,
          status: 200,
          json: async () => ({
            zone: 'demo.pens.example.com',
            member: { id: 2, handle: 'bob', role: 'member' },
            this_device: { id: 2, name: 'bob-laptop', kind: 'personal' },
            devices: [{ id: 2, name: 'bob-laptop', kind: 'personal' }],
            pending_device_keys: [],
            is_admin: false,
            is_owner: false,
            can_invite: false,
          }),
        };
      },
    });
    await portal.load();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(portal.getActiveView(), 'devices');
    assert.equal(byId['connect-actions'].hidden, false);
    byId['connect-machine'].onclick();
    assert.equal(loc.hash, '#connect');
    assert.equal(portal.getActiveView(), 'sites');
    assert.equal(byId['host-remote-cta'].hidden, false);
    assert.equal(byId['host-step-fields'].hidden, true);
    assert.ok(fetched.every(u => !u.startsWith('/api/admin/')));
    portal.destroy();
  }

  // buildConnectCommands unit checks + strict Option A, zero start.sh/start.ps1 --link-stdin connect,
  // and no-secret-in-argv static guards across all core/portal/ files.
  const cmds = buildConnectCommands({ host: 'demo.gate.hogman.network' });
  assert.equal(cmds.unixPortalCmd, '~/hogman connect --no-console');
  assert.equal(cmds.winPortalCmd, '& "$env:USERPROFILE\\hogman.exe" connect --no-console');
  assert.equal(cmds.unixCmd, '~/hogman connect');
  assert.equal(cmds.winCmd, '& "$env:USERPROFILE\\hogman.exe" connect');
  assert.equal(cmds.unixNoConsoleCmd, '~/hogman connect --no-console');
  assert.equal(cmds.winNoConsoleCmd, '& "$env:USERPROFILE\\hogman.exe" connect --no-console');
  assert.equal(cmds.unixInstallCmd, undefined, 'must not emit start.sh --link-stdin connect');
  assert.equal(cmds.winInstallCmd, undefined, 'must not emit start.ps1 -LinkStdin connect');
  assert.equal(cmds.installNote, CONNECT_INSTALL_NOTE);
  for (const val of Object.values(cmds)) {
    if (typeof val === 'string') {
      assert.doesNotMatch(val, /--allow-node/i);
      assert.doesNotMatch(val, /node-key/i);
      assert.doesNotMatch(val, /\bs=/);
      assert.doesNotMatch(val, /--link-stdin\s+connect|-LinkStdin\s+['"]?connect|start\.sh|start\.ps1/i);
    }
  }
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman lock connect-code/);
  assert.match(CONNECT_PENLOCK_NOTE, /genesis_aum_hash/);
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman lock approve/);
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman lock approve-site/);
  assert.doesNotMatch(CONNECT_PENLOCK_NOTE, /--sas\s+\S/i);
  assert.throws(() => buildConnectCommands({ host: 'evil.example;id' }), /invalid host/);

  const portalRoot = new URL('../../portal/', import.meta.url);
  const walkPortal = dirURL => {
    const out = [];
    for (const ent of fs.readdirSync(dirURL, { withFileTypes: true })) {
      const child = new URL(ent.name + (ent.isDirectory() ? '/' : ''), dirURL);
      if (ent.isDirectory()) out.push(...walkPortal(child));
      else if (/\.(html|js|mjs)$/i.test(ent.name)) out.push(child);
    }
    return out;
  };
  for (const f of walkPortal(portalRoot)) {
    const src = fs.readFileSync(f, 'utf8');
    assert.doesNotMatch(src, /--allow-node/i, `${f.pathname} must not contain --allow-node (Option A Pen Lock only)`);
    assert.doesNotMatch(src, /status\s+--node-key/i, `${f.pathname} must not instruct hogman status --node-key`);
    assert.doesNotMatch(src, /hogman\s+connect\s+['"]?s=/i, `${f.pathname} must never put setup code in hogman connect argv`);
    assert.doesNotMatch(src, /--link-stdin\s+connect|-LinkStdin\s+['"]?connect/i, `${f.pathname} must never emit --link-stdin connect / -LinkStdin connect`);
    if (f.pathname.endsWith('.js')) {
      assert.doesNotMatch(src, /\b(innerHTML|outerHTML|insertAdjacentHTML)\b/, `${f.pathname} must not use innerHTML`);
    }
  }

  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  assert.match(html, /Add another device/);
  assert.match(html, /Browse this pen from your phone, tablet, or another laptop\./);
  assert.match(html, /Connect a machine/);
  assert.match(html, /one initial terminal\/SSH command, then manage and share everything on that box from your browser\./);
});

test('renderDirectory renders unlisted entries for owner with Only you badge, CT-log honesty copy, and zero innerHTML', async () => {
  const { byId, doc } = makeFakeDoc(['sites', 'sites-err', 'sites-info', 'sites-empty', 'directory', 'copy-toast']);
  byId['copy-toast'].hidden = true;
  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    return { ok: true };
  };
  const pressTwice = createPressTwice({ setTimer: () => 1, clearTimer() {} });

  const sites = [
    {
      name: 'k7x9m2p4q8r1.demo.pens.example.com',
      short_name: 'k7x9m2p4q8r1',
      member: 'alice',
      note: '',
      private: true,
      unlisted: true,
      pen_only: true,
      online: true,
      can_manage: true,
      remove_device_id: 99,
    },
    {
      name: 'm3p8q2w5r7t1.demo.pens.example.com',
      short_name: 'm3p8q2w5r7t1',
      member: 'alice',
      note: 'Workshop <img src=x onerror=alert(1)>',
      private: true,
      unlisted: true,
      pen_only: true,
      online: false,
      can_manage: true,
    },
    {
      name: 'photos.demo.pens.example.com',
      short_name: 'photos',
      member: 'alice',
      note: 'Family photos',
      private: false,
      unlisted: false,
      can_manage: true,
    },
  ];

  renderDirectory(doc, sites, { api, pressTwice, clipboard: { writeText: async () => {} } });

  const items = byId.directory.children;
  assert.equal(items.length, 3);

  // 1. Unlisted entry with empty note defaults to "Home server", shows raw FQDN, "Only you" badge + honesty copy.
  const unlistedDefault = items[0];
  assert.equal(unlistedDefault.className, 'site-unlisted');
  const link0 = findByTag(unlistedDefault, 'a');
  assert.ok(link0);
  assert.equal(link0.href, 'https://k7x9m2p4q8r1.demo.pens.example.com');
  assert.equal(link0.textContent, UNLISTED_DEFAULT_LABEL);
  assert.equal(link0.textContent, 'Home server');
  const host0 = unlistedDefault.querySelector('.site-host');
  assert.ok(host0);
  assert.equal(host0.textContent, 'k7x9m2p4q8r1.demo.pens.example.com');
  const badge0 = unlistedDefault.querySelector('.site-unlisted-badge');
  assert.ok(badge0);
  assert.equal(badge0.textContent, 'Only you');
  assert.equal(badge0.getAttribute('title'), UNLISTED_HONESTY_COPY);
  const note0 = unlistedDefault.querySelector('.site-unlisted-note');
  assert.ok(note0);
  assert.equal(note0.textContent, UNLISTED_HONESTY_COPY);
  assert.match(note0.textContent, /Hidden from other members/i);
  assert.match(note0.textContent, /not secret/i);
  assert.match(note0.textContent, /CT logs/i);
  assert.match(note0.textContent, /Pen Lock controls access/i);

  // Press-twice Remove uses the friendly "Home server" label (not raw random label).
  const rm0 = findButton(unlistedDefault, 'Remove');
  assert.ok(rm0);
  await rm0.onclick();
  assert.equal(rm0.textContent, 'Remove Home server and disconnect its server?');
  await rm0.onclick();
  assert.deepEqual(apiCalls[0], { method: 'DELETE', path: '/devices/99?only_name=k7x9m2p4q8r1', body: undefined });

  // 2. Unlisted entry with custom note keeps custom text strictly in textContent (zero HTML injection).
  const unlistedNamed = items[1];
  assert.equal(unlistedNamed.className, 'site-unlisted');
  const link1 = findByTag(unlistedNamed, 'a');
  assert.equal(link1.textContent, 'Workshop <img src=x onerror=alert(1)>');
  assert.equal(unlistedNamed.querySelector('.site-unlisted-badge').textContent, 'Only you');
  assert.equal(unlistedNamed.querySelector('.site-unlisted-note').textContent, UNLISTED_HONESTY_COPY);

  // 3. Normal listed site has neither "Only you" badge nor unlisted honesty subtitle.
  const listed = items[2];
  assert.equal(listed.className, '');
  assert.equal(listed.querySelector('.site-unlisted-badge'), null);
  assert.equal(listed.querySelector('.site-unlisted-note'), null);

  // Static check: directory.js never touches innerHTML.
  const dirSrc = fs.readFileSync(new URL('../../portal/js/directory.js', import.meta.url), 'utf8');
  assert.doesNotMatch(dirSrc, /\b(innerHTML|outerHTML|insertAdjacentHTML)\b/);
});
