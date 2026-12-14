import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DASHBOARD_APP_JS_PATH = path.resolve(__dirname, '../../join/internal/dashboard/web/app.js');
const DASHBOARD_APP_JS_SOURCE = fs.readFileSync(DASHBOARD_APP_JS_PATH, 'utf8');
const CONSOLE_APP_JS_PATH = path.resolve(__dirname, '../../join/internal/console/web/app.js');
const CONSOLE_APP_JS_SOURCE = fs.readFileSync(CONSOLE_APP_JS_PATH, 'utf8');

class FakeClassList {
  constructor(owner) {
    this.owner = owner;
  }
  _set() {
    return new Set(String(this.owner.className || '').split(/\s+/).filter(Boolean));
  }
  _save(set) {
    this.owner.className = Array.from(set).join(' ');
  }
  add(c) {
    const s = this._set();
    s.add(c);
    this._save(s);
  }
  remove(c) {
    const s = this._set();
    s.delete(c);
    this._save(s);
  }
  contains(c) {
    return this._set().has(c);
  }
  toggle(c, force) {
    const s = this._set();
    if (force === undefined) {
      if (s.has(c)) s.delete(c);
      else s.add(c);
    } else if (force) {
      s.add(c);
    } else {
      s.delete(c);
    }
    this._save(s);
  }
}

class FakeNode {
  constructor(tag, id = '') {
    this.tag = String(tag || 'div').toLowerCase();
    this.id = id;
    this.type = '';
    this.className = '';
    this.classList = new FakeClassList(this);
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.title = '';
    this.textContent = '';
    this.dataset = {};
    this.attrs = {};
    this.children = [];
    this.listeners = new Map();
  }
  get childNodes() {
    return this.children;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  getAttribute(k) {
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }
  removeAttribute(k) {
    delete this.attrs[k];
  }
  addEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    list.push(fn);
    this.listeners.set(type, list);
  }
  removeEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    this.listeners.set(type, list.filter((h) => h !== fn));
  }
  async dispatch(type, event = { preventDefault() {} }) {
    const list = this.listeners.get(type) || [];
    for (const fn of list) {
      await fn(event);
    }
  }
  appendChild(child) {
    this.children.push(child);
    return child;
  }
  prepend(child) {
    this.children.unshift(child);
    return child;
  }
  replaceChildren(...nodes) {
    this.children = [];
    for (const n of nodes) {
      this.children.push(n);
    }
  }
  querySelectorAll(sel) {
    const out = [];
    const cls = sel.startsWith('.') ? sel.slice(1) : null;
    const tag = cls ? null : sel.toLowerCase();
    const walk = (node) => {
      for (const child of node.children || []) {
        if (!child || typeof child !== 'object') continue;
        if (cls && typeof child.className === 'string' && child.className.split(/\s+/).includes(cls)) {
          out.push(child);
        } else if (tag && child.tag === tag) {
          out.push(child);
        }
        if (child.children) walk(child);
      }
    };
    walk(this);
    return out;
  }
  focus() {}
  select() {}
}

function collectText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  let out = node.textContent || '';
  for (const child of node.children || []) {
    const sub = collectText(child);
    if (sub) out += (out ? ' ' : '') + sub;
  }
  return out;
}

function findButton(root, label) {
  return root.querySelectorAll('button').find((b) => collectText(b) === label) || null;
}

async function flushMicrotasks(rounds = 32) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

async function bootDashboard(opts = {}) {
  const defaultZone = opts.defaultZone || 'alpha.pens.example.test';
  const pens = opts.pens || [
    {
      zone: defaultZone,
      short_name: 'alpha',
      running: true,
      supports_dashboard: true,
      pending_count: 0,
    },
  ];
  const machinesByZone = opts.machinesByZone || {};
  const locationSpec = opts.location || {
    protocol: 'https:',
    hostname: 'admin-a2b3c4d5e6f7.pens.example.test',
    host: 'admin-a2b3c4d5e6f7.pens.example.test',
    origin: 'https://admin-a2b3c4d5e6f7.pens.example.test',
    pathname: '/',
    search: '',
    hash: '',
  };

  const byId = new Map();
  const getById = (id) => {
    if (!byId.has(id)) byId.set(id, new FakeNode('div', id));
    return byId.get(id);
  };

  const doc = {
    hidden: false,
    getElementById: getById,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text), children: [] }),
    addEventListener() {},
    removeEventListener() {},
  };

  const storage = new Map();
  if (opts.preStoredSession) {
    storage.set(
      'hogman_dashboard_session_v1',
      JSON.stringify({ bearer_token: 'a'.repeat(64), csrf_token: 'b'.repeat(64) })
    );
  }
  const win = {
    location: Object.assign({}, locationSpec, {
      assign() {},
    }),
    history: { replaceState() {} },
    sessionStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
  };

  const overviewZones = [];
  const machineOverviewCalls = [];
  const fetchMock = async (reqPath, fetchOpts = {}) => {
    const method = (fetchOpts.method || 'GET').toUpperCase();
    if (method === 'POST' && reqPath === '/api/auth') {
      return {
        ok: true,
        status: 200,
        async json() {
          return { bearer_token: 'a'.repeat(64), csrf_token: 'b'.repeat(64) };
        },
      };
    }
    if (method === 'GET' && reqPath === '/api/pens') {
      return {
        ok: true,
        status: 200,
        async json() {
          return { default_pen: defaultZone, pens };
        },
      };
    }
    if (method === 'GET' && reqPath === '/api/servers') {
      return {
        ok: true,
        status: 200,
        async json() {
          return { servers: [], shares_only_links: {} };
        },
      };
    }
    const ovMatch = reqPath.match(/^\/api\/pens\/([^/]+)\/overview$/);
    if (method === 'GET' && ovMatch) {
      const z = decodeURIComponent(ovMatch[1]);
      overviewZones.push(z);
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            pen: { zone: z, pen_lock_enabled: true },
            me: {
              handle: 'alice',
              role: 'owner',
              is_owner: true,
              is_admin: true,
              can_sign_penlock: true,
              can_approve_own_devices: true,
              can_sign_sites: true,
              owners: 1,
            },
            pending_approvals: [],
            machines: machinesByZone[z] || [],
            sites: [],
            devices: [],
            members: [],
          };
        },
      };
    }
    if (method === 'POST' && reqPath === '/api/servers/overview') {
      const payload = JSON.parse(fetchOpts.body);
      machineOverviewCalls.push(payload);
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            hostname: 'media-box',
            platform: 'darwin/arm64',
            console_fqdn: payload.console_fqdn,
            shares: [],
            servers: opts.machineServers || [],
          };
        },
      };
    }
    throw new Error(`unexpected fetch: ${method} ${reqPath}`);
  };

  const sandbox = {
    window: win,
    document: doc,
    fetch: fetchMock,
    URL,
    URLSearchParams,
    navigator: { clipboard: { writeText: async () => {} } },
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    console,
  };
  vm.createContext(sandbox);
  vm.runInContext(DASHBOARD_APP_JS_SOURCE, sandbox, { filename: DASHBOARD_APP_JS_PATH });
  await flushMicrotasks();

  assert.equal(byId.get('auth-banner')?.textContent || '', '', 'unexpected auth error during boot');
  return { byId, overviewZones, machineOverviewCalls };
}

async function bootStandaloneConsole(servers) {
  const byId = new Map();
  const getById = (id) => {
    if (!byId.has(id)) byId.set(id, new FakeNode('div', id));
    return byId.get(id);
  };
  const doc = {
    hidden: false,
    getElementById: getById,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text), children: [] }),
    addEventListener() {},
    removeEventListener() {},
  };
  const win = {
    location: { protocol: 'https:', pathname: '/', search: '', hash: '' },
    history: { replaceState() {} },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  };
  const overviewPaths = [];
  const fetchMock = async (reqPath) => {
    overviewPaths.push(reqPath);
    if (reqPath.startsWith('/api/overview')) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            mode: 'remote',
            hostname: 'home-box',
            platform: 'linux/amd64',
            shares: [],
            servers,
            pens: [],
          };
        },
      };
    }
    throw new Error(`unexpected console fetch: ${reqPath}`);
  };

  const sandbox = {
    window: win,
    document: doc,
    fetch: fetchMock,
    URL,
    URLSearchParams,
    navigator: { clipboard: { writeText: async () => {} } },
    setTimeout: () => 1,
    clearTimeout: () => {},
    console,
  };
  vm.createContext(sandbox);
  vm.runInContext(CONSOLE_APP_JS_SOURCE, sandbox, { filename: CONSOLE_APP_JS_PATH });
  await flushMicrotasks();
  return { byId, overviewPaths };
}

test('dashboard Running on this server defaults to Known apps (N), switches cleanly to All ports (M) with no extra fetch', async () => {
  const zone = 'alpha.pens.example.test';
  const { byId, machineOverviewCalls } = await bootDashboard({
    defaultZone: zone,
    machinesByZone: {
      [zone]: [
        {
          console_fqdn: `c123456789ab.${zone}`,
          short_name: 'c123456789ab',
          display_name: 'Media Box',
          device_name: 'media-box',
          member: 'alice',
          approved: true,
          online: true,
          can_manage: true,
        },
      ],
    },
    machineServers: [
      { port: 8080, target: '8080', label: 'qBittorrent', suggested_name: 'qbittorrent', process: 'qbittorrent-nox', exposure: 'loopback', known_app: true },
      { port: 8384, target: '8384', label: 'Syncthing', suggested_name: 'syncthing', process: 'syncthing', exposure: 'loopback', known_app: true },
      { port: 8790, target: '8790', label: 'customsrv', suggested_name: 'customsrv', process: 'customsrv', exposure: 'loopback', known_app: false, system_noise: false },
      { port: 1143, target: '1143', label: 'bridge', suggested_name: 'bridge', process: 'bridge', exposure: 'loopback', known_app: false, system_noise: true },
      { port: 5432, target: '5432', label: 'postgres', suggested_name: 'postgres', process: 'postgres', exposure: 'loopback', known_app: false, system_noise: true },
    ],
  });

  const manageBtn = findButton(byId.get('servers-list').children[0], 'Manage shares →');
  assert.ok(manageBtn);
  await manageBtn.dispatch('click');
  await flushMicrotasks();

  // Single fetch with all: true.
  assert.equal(machineOverviewCalls.length, 1);
  assert.equal(machineOverviewCalls[0].all, true);

  const knownBtn = byId.get('machine-filter-known');
  const allBtn = byId.get('machine-filter-all');
  const appsList = byId.get('machine-apps-list');

  assert.equal(knownBtn.textContent, 'Known apps (2)');
  assert.equal(allBtn.textContent, 'All ports (5)');
  assert.equal(knownBtn.classList.contains('active'), true);
  assert.equal(knownBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(knownBtn.getAttribute('aria-selected'), 'true');
  assert.equal(allBtn.classList.contains('active'), false);
  assert.equal(allBtn.getAttribute('aria-pressed'), 'false');

  // Known apps view shows only the 2 recognized apps.
  assert.equal(appsList.children.length, 2);
  const knownText = collectText(appsList);
  assert.match(knownText, /qBittorrent/);
  assert.match(knownText, /Syncthing/);
  assert.doesNotMatch(knownText, /customsrv/);
  assert.doesNotMatch(knownText, /postgres/);

  // Switch to All ports -> shows all 5 entries with Background service badge and ZERO extra fetches.
  await allBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(machineOverviewCalls.length, 1, 'switching tabs must not make extra network requests');
  assert.equal(allBtn.classList.contains('active'), true);
  assert.equal(allBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(knownBtn.classList.contains('active'), false);
  assert.equal(appsList.children.length, 5);
  const allText = collectText(appsList);
  assert.match(allText, /customsrv/);
  assert.match(allText, /Port 8790/);
  assert.match(allText, /postgres/);
  assert.match(allText, /Background service/);

  // Switch back to Known apps.
  await knownBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(machineOverviewCalls.length, 1);
  assert.equal(appsList.children.length, 2);
});

test('dashboard Running on this server shows helpful empty state when Known apps is 0 and All ports > 0', async () => {
  const zone = 'alpha.pens.example.test';
  const { byId } = await bootDashboard({
    defaultZone: zone,
    machinesByZone: {
      [zone]: [
        {
          console_fqdn: `c123456789ab.${zone}`,
          short_name: 'c123456789ab',
          display_name: 'Custom Box',
          device_name: 'custom-box',
          member: 'alice',
          approved: true,
          online: true,
          can_manage: true,
        },
      ],
    },
    machineServers: [
      { port: 1538, target: '1538', label: 'myhelper', suggested_name: 'myhelper', process: 'myhelper', exposure: 'loopback', known_app: false, system_noise: false },
      { port: 5432, target: '5432', label: 'postgres', suggested_name: 'postgres', process: 'postgres', exposure: 'loopback', known_app: false, system_noise: true },
    ],
  });

  await findButton(byId.get('servers-list').children[0], 'Manage shares →').dispatch('click');
  await flushMicrotasks();

  assert.equal(byId.get('machine-filter-known').textContent, 'Known apps (0)');
  assert.equal(byId.get('machine-filter-all').textContent, 'All ports (2)');
  const appsList = byId.get('machine-apps-list');
  const emptyText = collectText(appsList);
  assert.match(
    emptyText,
    /No recognized web apps detected\. Switch to All ports \(2\) to view other listening ports, or use Share a port or app to enter a port directly\./
  );

  // Clicking the inline CTA switches to All ports (2).
  const ctaBtn = findButton(appsList, 'View All ports (2)');
  assert.ok(ctaBtn);
  await ctaBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('machine-filter-all').classList.contains('active'), true);
  assert.equal(appsList.children.length, 2);
});

test('standalone console Known apps (N) / All ports (M) toggle filters accurately and handles empty known apps', async () => {
  const { byId, overviewPaths } = await bootStandaloneConsole([
    { port: 8080, target: '8080', label: 'qBittorrent', suggested_name: 'qbittorrent', process: 'qbittorrent', exposure: 'loopback', known_app: true },
    { port: 8790, target: '8790', label: 'customsrv', suggested_name: 'customsrv', process: 'customsrv', exposure: 'loopback', known_app: false },
    { port: 1025, target: '1025', label: 'bridge', suggested_name: 'bridge', process: 'bridge', exposure: 'loopback', known_app: false, system_noise: true },
  ]);

  assert.deepEqual(overviewPaths, ['/api/overview?all=1']);
  assert.equal(byId.get('servers-filter-known').textContent, 'Known apps (1)');
  assert.equal(byId.get('servers-filter-all').textContent, 'All ports (3)');
  assert.equal(byId.get('servers-list').children.length, 1);
  assert.match(collectText(byId.get('servers-list')), /qBittorrent/);

  await byId.get('servers-filter-all').dispatch('click');
  await flushMicrotasks();
  assert.equal(overviewPaths.length, 1, 'tab switch must not refetch /api/overview');
  assert.equal(byId.get('servers-list').children.length, 3);
  assert.match(collectText(byId.get('servers-list')), /Background service/);

  // Empty Known apps with All ports > 0
  const emptyRun = await bootStandaloneConsole([
    { port: 8790, target: '8790', label: 'customsrv', suggested_name: 'customsrv', process: 'customsrv', exposure: 'loopback', known_app: false },
  ]);
  assert.equal(emptyRun.byId.get('servers-filter-known').textContent, 'Known apps (0)');
  assert.equal(emptyRun.byId.get('servers-filter-all').textContent, 'All ports (1)');
  assert.match(
    collectText(emptyRun.byId.get('servers-list')),
    /No recognized web apps detected\. Switch to All ports \(1\) to view other listening ports, or use Share a port or app to enter a port directly\./
  );
});
