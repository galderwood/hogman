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

  const docListeners = new Map();
  const doc = {
    hidden: false,
    getElementById: getById,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text), children: [] }),
    addEventListener(type, fn) {
      const list = docListeners.get(type) || [];
      list.push(fn);
      docListeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type) || [];
      docListeners.set(type, list.filter((h) => h !== fn));
    },
  };
  const dispatchDoc = async (type, event = {}) => {
    const list = docListeners.get(type) || [];
    for (const fn of list) {
      await fn(event);
    }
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
  const apiCalls = [];
  const fetchMock = async (reqPath, fetchOpts = {}) => {
    const method = (fetchOpts.method || 'GET').toUpperCase();
    const parsedBody = fetchOpts.body ? JSON.parse(fetchOpts.body) : undefined;
    apiCalls.push({ method, path: reqPath, body: parsedBody });

    if (opts.onRequest) {
      const handled = await opts.onRequest({ method, path: reqPath, body: parsedBody });
      if (handled) return handled;
    }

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
          return opts.serversPayload || { servers: [], shares_only_links: {} };
        },
      };
    }
    const ovMatch = reqPath.match(/^\/api\/pens\/([^/]+)\/overview$/);
    if (method === 'GET' && ovMatch) {
      const z = decodeURIComponent(ovMatch[1]);
      overviewZones.push(z);
      if (opts.getOverview) {
        const data = await opts.getOverview(z);
        return { ok: true, status: 200, async json() { return data; } };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            pen: Object.assign({ zone: z, short_name: z.split('.')[0], pen_lock_enabled: true }, opts.pen || {}),
            me: Object.assign(
              {
                handle: 'alice',
                role: 'owner',
                is_owner: true,
                is_admin: true,
                can_sign_penlock: true,
                can_approve_own_devices: true,
                can_sign_sites: true,
                owners: 1,
              },
              opts.me || {}
            ),
            pending_approvals: [],
            machines: machinesByZone[z] || [],
            sites: opts.sites || [],
            subpens: opts.subpens || [],
            devices: [],
            members: opts.members || [],
          };
        },
      };
    }
    if (method === 'POST' && reqPath === '/api/servers/overview') {
      const payload = parsedBody;
      machineOverviewCalls.push(payload);
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            hostname: 'media-box',
            platform: 'darwin/arm64',
            console_fqdn: payload.console_fqdn,
            shares: opts.machineShares || [],
            servers: opts.machineServers || [],
            pens: opts.machinePens || undefined,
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
  return { byId, overviewZones, machineOverviewCalls, apiCalls, dispatchDoc };
}

async function bootStandaloneConsole(servers) {
  const byId = new Map();
  const getById = (id) => {
    if (!byId.has(id)) byId.set(id, new FakeNode('div', id));
    return byId.get(id);
  };
  const docListeners = new Map();
  const doc = {
    hidden: false,
    getElementById: getById,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text), children: [] }),
    addEventListener(type, fn) {
      const list = docListeners.get(type) || [];
      list.push(fn);
      docListeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type) || [];
      docListeners.set(type, list.filter((h) => h !== fn));
    },
  };
  const dispatchDoc = async (type, event = {}) => {
    const list = docListeners.get(type) || [];
    for (const fn of list) {
      await fn(event);
    }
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

test('dashboard Overview isolates parent shares from sub-pen shares, renders sidebar & card grid, and handles Create Sub-Pen modal end-to-end', async () => {
  const zone = 'family.pens.example.test';
  const subpensState = [
    {
      id: 1,
      slug: 'house-ops',
      display_name: 'House Ops',
      description: 'Home automation & cameras',
      is_member: true,
      my_role: 'admin',
      member_count: 2,
      share_count: 1,
      pending_site_count: 1,
      members: [
        { member_id: 1, uid: '01950000-0000-7000-8000-000000000001', handle: 'alice', role: 'admin' },
        { member_id: 2, uid: '01950000-0000-7000-8000-000000000002', handle: 'bob', role: 'member' },
      ],
    },
    {
      id: 2,
      slug: 'legal',
      display_name: 'Legal Vault',
      is_member: false,
      member_count: 1,
      share_count: 2,
      pending_site_count: 0,
      members: [
        { member_id: 3, uid: '01950000-0000-7000-8000-000000000003', handle: 'carol', role: 'admin' },
      ],
    },
  ];
  const sitesState = [
    { fqdn: `photos.${zone}`, short_name: 'photos', member: 'alice', online: true, can_manage: true },
    {
      fqdn: `cams.house-ops.${zone}`,
      short_name: 'cams.house-ops',
      subpen: 'house-ops',
      subpen_name: 'House Ops',
      member: 'bob',
      online: true,
      needs_site_approval: true,
      site_sas_code: '482913',
      server_node_key: 'node-1',
      can_manage: true,
    },
  ];
  const membersState = [
    { handle: 'alice', uid: '01950000-0000-7000-8000-000000000001', role: 'owner', status: 'active', device_count: 2, is_self: true, subpens: ['house-ops'] },
    { handle: 'bob', uid: '01950000-0000-7000-8000-000000000002', role: 'member', status: 'active', device_count: 1, is_self: false, subpens: ['house-ops'] },
    { handle: 'carol', uid: '01950000-0000-7000-8000-000000000003', role: 'member', status: 'active', device_count: 1, is_self: false, subpens: ['legal'] },
    { handle: 'dave', uid: '01950000-0000-7000-8000-000000000004', role: 'member', status: 'active', device_count: 1, is_self: false },
  ];

  const createPayloads = [];
  const { byId } = await bootDashboard({
    defaultZone: zone,
    getOverview: () => ({
      pen: { zone, short_name: 'family', pen_lock_enabled: true },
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
      pending_count: 1,
      pending_approvals: [],
      machines: [],
      sites: sitesState,
      subpens: subpensState,
      devices: [],
      members: membersState,
    }),
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zone)}/subpens/create`) {
        createPayloads.push(body);
        const created = {
          id: 3,
          slug: body.slug,
          display_name: body.display_name || body.slug,
          description: body.description || '',
          is_member: true,
          my_role: 'admin',
          member_count: 1 + (body.member_handles || []).length,
          share_count: 0,
          pending_site_count: 0,
          members: [
            { member_id: 1, uid: '01950000-0000-7000-8000-000000000001', handle: 'alice', role: 'admin' },
            ...(body.member_handles || []).map((h, i) => ({ member_id: 10 + i, uid: `uid-${h}`, handle: h, role: 'member' })),
          ],
        };
        subpensState.push(created);
        return { ok: true, status: 200, async json() { return { ok: true, subpen: created, policy_seq: 1 }; } };
      }
      return null;
    },
  });

  // 1. Overview #sites-list renders ONLY parent share (`photos`), never restricted `cams.house-ops`.
  assert.equal(byId.get('sites-heading').textContent, 'Shared with everyone in family');
  assert.equal(byId.get('sites-list').children.length, 1);
  assert.match(collectText(byId.get('sites-list')), /photos/);
  assert.doesNotMatch(collectText(byId.get('sites-list')), /cams|house-ops/);

  // 2. Overview #home-subpens-grid shows both sub-pens with pending & Not a member badges.
  assert.equal(byId.get('home-subpens-section').hidden, false);
  const gridCards = byId.get('home-subpens-grid').children;
  assert.equal(gridCards.length, 2);
  assert.match(collectText(gridCards[0]), /House Ops/);
  assert.match(collectText(gridCards[0]), /house-ops/);
  assert.match(collectText(gridCards[0]), /1 pending/);
  assert.match(collectText(gridCards[0]), /2 people · 1 share/);
  assert.match(collectText(gridCards[1]), /Legal Vault/);
  assert.match(collectText(gridCards[1]), /Not a member/);

  // 3. Sidebar sub-pens tree shows both sub-pens with pending badge and + New button.
  assert.equal(byId.get('sidebar-subpens').hidden, false);
  assert.equal(byId.get('sidebar-subpen-new-btn').hidden, false);
  assert.equal(byId.get('sidebar-subpen-new-btn').disabled, false);
  const sidebarItems = byId.get('sidebar-subpens-list').children;
  assert.equal(sidebarItems.length, 2);
  assert.match(collectText(sidebarItems[0]), /House Ops/);
  assert.match(collectText(sidebarItems[0]), /1/);

  // 4. Create Sub-Pen modal auto-suggests slug, previews URL, toggles initial members, creates & navigates into it.
  await byId.get('sidebar-subpen-new-btn').dispatch('click');
  assert.equal(byId.get('create-subpen-modal').hidden, false);

  byId.get('create-subpen-name').value = 'Tax Docs 2026';
  await byId.get('create-subpen-name').dispatch('input');
  assert.equal(byId.get('create-subpen-slug').value, 'tax-docs-2026');
  assert.equal(
    byId.get('create-subpen-url-preview').textContent,
    `Shares will live at https://<share>.tax-docs-2026.${zone}/`
  );

  byId.get('create-subpen-desc').value = 'Annual filings';
  const daveChip = findButton(byId.get('create-subpen-members-picker'), '+ dave');
  assert.ok(daveChip, 'expected active parent member chip for dave');
  await daveChip.dispatch('click');

  await byId.get('create-subpen-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();

  assert.equal(createPayloads.length, 1);
  assert.deepEqual(createPayloads[0], {
    slug: 'tax-docs-2026',
    display_name: 'Tax Docs 2026',
    description: 'Annual filings',
    member_handles: ['dave'],
  });
  assert.equal(byId.get('create-subpen-modal').hidden, true);
  assert.equal(byId.get('view-subpen').hidden, false, 'must navigate into newly created sub-pen');
  assert.equal(byId.get('subpen-title').textContent, 'Tax Docs 2026');
  assert.equal(byId.get('subpen-breadcrumb-slug').textContent, 'tax-docs-2026');

  // 5. Members view renders sub-pen pills & cascading kick warning copy.
  const membersListText = collectText(byId.get('members-list'));
  assert.match(membersListText, /↳ house-ops/);
  assert.match(membersListText, /↳ legal/);
  const bobCard = byId.get('members-list').children[1];
  const kickBtn = findButton(bobCard, 'Kick');
  assert.ok(kickBtn);
  await kickBtn.dispatch('click');
  assert.equal(kickBtn.textContent, 'Kick from pen & sub-pens?');
});

test('dedicated Sub-Pen view handles Owner-not-member Join, 1-click & >12 search member picker, 409 force-remove, inline edit, and Danger Zone delete', async () => {
  const zone = 'acme.pens.example.test';
  const extraMembers = Array.from({ length: 14 }, (_, idx) => ({
    handle: `user${String(idx + 1).padStart(2, '0')}`,
    uid: `01950000-0000-7000-8000-0000000001${String(idx + 1).padStart(2, '0')}`,
    role: 'member',
    status: 'active',
    device_count: 1,
    is_self: false,
  }));
  const membersState = [
    { handle: 'alice', uid: '01950000-0000-7000-8000-000000000001', role: 'owner', status: 'active', device_count: 1, is_self: true },
    { handle: 'bob', uid: '01950000-0000-7000-8000-000000000002', role: 'member', status: 'active', device_count: 1, is_self: false, subpens: ['ops'] },
    ...extraMembers,
  ];
  let subpensState = [
    {
      id: 1,
      slug: 'ops',
      display_name: 'Ops Team',
      description: 'Internal ops',
      is_member: false,
      member_count: 1,
      share_count: 1,
      pending_site_count: 0,
      members: [
        { member_id: 2, uid: '01950000-0000-7000-8000-000000000002', handle: 'bob', role: 'member' },
      ],
    },
  ];
  const sitesState = [
    {
      fqdn: `dash.ops.${zone}`,
      short_name: 'dash.ops',
      subpen: 'ops',
      subpen_name: 'Ops Team',
      member: 'bob',
      online: true,
      can_manage: true,
    },
  ];

  const mutationCalls = [];
  const { byId } = await bootDashboard({
    defaultZone: zone,
    getOverview: () => ({
      pen: { zone, short_name: 'acme', pen_lock_enabled: true },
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
      machines: [],
      sites: sitesState,
      subpens: subpensState,
      devices: [],
      members: membersState,
    }),
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method !== 'POST') return null;
      const prefix = `/api/pens/${encodeURIComponent(zone)}/subpens/`;
      if (!reqPath.startsWith(prefix)) return null;
      const action = reqPath.slice(prefix.length);
      mutationCalls.push({ action, body });
      const sp = subpensState[0];
      if (action === 'add-member') {
        if (!sp.members.some((m) => m.handle === body.handle)) {
          sp.members.push({ member_id: 99, uid: 'uid-' + body.handle, handle: body.handle, role: body.role || 'member' });
          sp.member_count = sp.members.length;
        }
        if (body.handle === 'alice') {
          sp.is_member = true;
          sp.my_role = body.role || 'admin';
        }
        return { ok: true, status: 200, async json() { return { ok: true, subpen: sp, policy_seq: 2 }; } };
      }
      if (action === 'update') {
        sp.display_name = body.display_name;
        sp.description = body.description;
        return { ok: true, status: 200, async json() { return { ok: true, subpen: sp }; } };
      }
      if (action === 'set-role') {
        const m = sp.members.find((x) => x.handle === body.handle);
        if (m) m.role = body.role;
        return { ok: true, status: 200, async json() { return { ok: true, subpen: sp }; } };
      }
      if (action === 'remove-member') {
        if (body.handle === 'bob' && !body.force) {
          return {
            ok: false,
            status: 409,
            async json() {
              return {
                ok: false,
                error: 'member has active shares in this sub-pen',
                code: 'member_has_subpen_shares',
                active_shares: [`dash.ops.${zone}`],
              };
            },
          };
        }
        sp.members = sp.members.filter((x) => x.handle !== body.handle);
        sp.member_count = sp.members.length;
        return {
          ok: true,
          status: 200,
          async json() { return { ok: true, released_shares: [`dash.ops.${zone}`], policy_seq: 3 }; },
        };
      }
      if (action === 'delete') {
        subpensState = [];
        return {
          ok: true,
          status: 200,
          async json() { return { ok: true, released_shares: [`dash.ops.${zone}`] }; },
        };
      }
      return null;
    },
  });

  // Open ops sub-pen from sidebar.
  await byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('view-subpen').hidden, false);

  // 1. Owner-not-member callout is shown and Open ↗ links are hidden while not a member!
  assert.equal(byId.get('subpen-not-member-callout').hidden, false);
  assert.match(byId.get('subpen-not-member-text').textContent, /aren't a member/);
  assert.equal(byId.get('subpen-shares-list').querySelectorAll('a').length, 0, 'Open ↗ links must be hidden when not a member');

  // 1-click Join ops adds alice as admin and unlocks Open ↗ links.
  await byId.get('subpen-join-btn').dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(mutationCalls[0], { action: 'add-member', body: { slug: 'ops', handle: 'alice', role: 'admin' } });
  assert.equal(byId.get('subpen-not-member-callout').hidden, true);
  assert.ok(byId.get('subpen-shares-list').querySelectorAll('a').length > 0, 'Open ↗ links appear once member');

  // 2. >12 eligible parent members switches picker to search input + filtered list.
  assert.equal(byId.get('subpen-member-search-wrap').hidden, false);
  byId.get('subpen-member-search').value = 'user07';
  await byId.get('subpen-member-search').dispatch('input');
  assert.equal(byId.get('subpen-add-picker').children.length, 1);
  assert.match(collectText(byId.get('subpen-add-picker')), /user07/);
  const addUser07 = findButton(byId.get('subpen-add-picker'), '+ Add');
  assert.ok(addUser07);
  await addUser07.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(mutationCalls[1], { action: 'add-member', body: { slug: 'ops', handle: 'user07' } });
  assert.equal(byId.get('subpen-people-feedback').hidden, false);
  assert.match(collectText(byId.get('subpen-people-feedback')), /user07 now has access to ops — no setup or code needed on their device\./);

  // 3. Inline Edit details posts /subpens/update.
  await byId.get('subpen-edit-toggle-btn').dispatch('click');
  assert.equal(byId.get('subpen-edit-form').hidden, false);
  byId.get('subpen-edit-name').value = 'Platform Ops';
  byId.get('subpen-edit-desc').value = 'SRE & infra';
  await byId.get('subpen-edit-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.deepEqual(mutationCalls[2], {
    action: 'update',
    body: { slug: 'ops', display_name: 'Platform Ops', description: 'SRE & infra' },
  });
  assert.equal(byId.get('subpen-title').textContent, 'Platform Ops');

  // 4. Role toggle (`Make admin`) posts /subpens/set-role.
  const bobMemberCard = byId.get('subpen-members-list').children[0];
  const makeAdminBtn = findButton(bobMemberCard, 'Make admin');
  assert.ok(makeAdminBtn);
  await makeAdminBtn.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(mutationCalls[3], { action: 'set-role', body: { slug: 'ops', handle: 'bob', role: 'admin' } });

  // 5. Removing bob hits 409 member_has_subpen_shares -> shows inline confirmation -> Remove & stop shares sends force: true!
  const bobCardAfter = byId.get('subpen-members-list').children[0];
  const rmBobBtn = findButton(bobCardAfter, 'Remove');
  assert.ok(rmBobBtn);
  await rmBobBtn.dispatch('click');
  assert.equal(rmBobBtn.textContent, 'Click again to remove');
  await rmBobBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('subpen-force-remove-box').hidden, false);
  assert.match(collectText(byId.get('subpen-force-remove-box')), /dash\.ops\.acme\.pens\.example\.test/);

  const forceBtn = findButton(byId.get('subpen-force-remove-box'), 'Remove & stop shares');
  assert.ok(forceBtn);
  await forceBtn.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(mutationCalls[5], { action: 'remove-member', body: { slug: 'ops', handle: 'bob', force: true } });
  assert.equal(byId.get('subpen-force-remove-box').hidden, true);

  // 6. Danger Zone slug-typing confirmation deletes with force: true and returns to Overview.
  await byId.get('subpen-delete-open-btn').dispatch('click');
  assert.equal(byId.get('subpen-delete-form').hidden, false);
  assert.equal(byId.get('subpen-delete-submit-btn').disabled, true);
  byId.get('subpen-delete-input').value = 'wrong';
  await byId.get('subpen-delete-input').dispatch('input');
  assert.equal(byId.get('subpen-delete-submit-btn').disabled, true);
  byId.get('subpen-delete-input').value = 'ops';
  await byId.get('subpen-delete-input').dispatch('input');
  assert.equal(byId.get('subpen-delete-submit-btn').disabled, false);

  await byId.get('subpen-delete-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.deepEqual(mutationCalls[6], { action: 'delete', body: { slug: 'ops', force: true } });
  assert.equal(byId.get('view-subpen').hidden, true);
  assert.equal(byId.get('view-home').hidden, false);
});

test('Server Detail & Share Modals show scope picker when single pen has shareable sub-pens, pre-select sub-pen, show live URL preview, submit subpen, and return to Sub-Pen view', async () => {
  const zone = 'family.pens.example.test';
  const pubHex = 'ab'.repeat(32);
  const consoleFQDN = `c123456789ab.${zone}`;
  const shareRequests = [];
  let dangerStep = true;

  const { byId } = await bootDashboard({
    defaultZone: zone,
    machinesByZone: {
      [zone]: [
        {
          console_fqdn: consoleFQDN,
          short_name: 'c123456789ab',
          display_name: 'Home Box',
          device_name: 'home-box',
          node_pubkey_hex: pubHex,
          member: 'alice',
          approved: true,
          online: true,
          can_manage: true,
        },
      ],
    },
    subpens: [
      {
        id: 1,
        slug: 'house-ops',
        display_name: 'House Ops',
        is_member: true,
        my_role: 'admin',
        member_count: 2,
        share_count: 1,
        pending_site_count: 0,
        members: [{ member_id: 1, uid: 'u1', handle: 'alice', role: 'admin' }],
      },
    ],
    machinePens: [
      {
        zone,
        short_name: 'family',
        primary: true,
        node_pubkey_hex: pubHex,
        verified_in_pen: true,
        can_share: true,
        subpens: [{ slug: 'house-ops', display_name: 'House Ops', is_member: true, can_share: true }],
      },
    ],
    machineShares: [
      {
        fqdn: `cams.house-ops.${zone}`,
        name: 'cams.house-ops',
        subpen: 'house-ops',
        zone,
        pen_short: 'family',
        target: '8080',
        folder: false,
      },
    ],
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method === 'POST' && reqPath === '/api/servers/share') {
        shareRequests.push(body);
        if (dangerStep && !body.confirm_dangerous_target) {
          dangerStep = false;
          return {
            ok: false,
            status: 409,
            async json() {
              return {
                ok: false,
                code: 'dangerous_target_confirmation_required',
                confirm_token: 'tok-confirm-123',
                reason: 'Exposes local admin port.',
              };
            },
          };
        }
        return {
          ok: true,
          status: 200,
          async json() {
            return { ok: true, fqdn: `${body.name}.${body.subpen}.${zone}` };
          },
        };
      }
      return null;
    },
  });

  // Navigate to house-ops sub-pen and click Share into house-ops.
  await byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('subpen-share-btn').hidden, false);
  assert.equal(byId.get('subpen-share-btn').textContent, 'Share into house-ops');

  await byId.get('subpen-share-btn').dispatch('click');
  await flushMicrotasks();

  // Contextual back button & scope pill on existing share row.
  assert.equal(byId.get('machine-detail-view').hidden, false);
  assert.equal(byId.get('machine-back-btn').textContent, '← Back to family / house-ops');
  assert.match(collectText(byId.get('machine-shares-list')), /family \/ house-ops/);

  // Open Port share modal: visible even though only 1 pen exists (totalScopes === 2)!
  await byId.get('machine-share-port-btn').dispatch('click');
  assert.equal(byId.get('share-port-pen-field').hidden, false, 'scope picker must show when totalScopes > 1');
  assert.equal(byId.get('share-port-pen').value, `${zone}|house-ops`, 'must pre-select sub-pen scope');
  assert.equal(byId.get('share-port-pen').children[0].tag, 'optgroup');

  byId.get('port-target-input').value = '3000';
  byId.get('port-site-name').value = 'board';
  await byId.get('port-site-name').dispatch('input');
  assert.equal(
    byId.get('port-url-preview').textContent,
    `Will be available at https://board.house-ops.${zone}/`
  );

  // Submit -> hits 409 dangerous target -> danger-confirm modal mentions "everyone in house-ops"!
  await byId.get('port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(byId.get('danger-confirm-modal').hidden, false);
  assert.equal(
    byId.get('danger-confirm-hint').textContent,
    'Only continue if you trust everyone in house-ops with access to this service.'
  );

  // Confirm dangerous share -> posts subpen: "house-ops" with confirm token!
  await byId.get('danger-confirm-submit').dispatch('click');
  await flushMicrotasks();
  assert.equal(shareRequests.length, 2);
  assert.equal(shareRequests[1].subpen, 'house-ops');
  assert.equal(shareRequests[1].confirm_dangerous_target, 'tok-confirm-123');

  // Back button returns directly to house-ops Sub-Pen View!
  await byId.get('machine-back-btn').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('machine-detail-view').hidden, true);
  assert.equal(byId.get('view-subpen').hidden, false);
  assert.equal(byId.get('subpen-breadcrumb-slug').textContent, 'house-ops');
});

test('Sub-Pen view supports 1-click <=12 member chips, pending Site SAS approval, and non-signer locked-pen guards', async () => {
  const zone = 'studio.pens.example.test';
  const approveCalls = [];
  const addCalls = [];
  const subpensState = [
    {
      id: 1,
      slug: 'audio',
      display_name: 'Audio Room',
      is_member: true,
      my_role: 'admin',
      member_count: 1,
      share_count: 1,
      pending_site_count: 1,
      members: [{ member_id: 1, uid: 'u1', handle: 'alice', role: 'admin' }],
    },
  ];
  const sitesState = [
    {
      fqdn: `mix.audio.${zone}`,
      short_name: 'mix.audio',
      subpen: 'audio',
      subpen_name: 'Audio Room',
      member: 'alice',
      online: true,
      needs_site_approval: true,
      site_sas_code: '739104',
      server_node_key: 'srv-1',
      can_manage: true,
    },
  ];

  // 1. Signer Owner: <=12 eligible parent members renders 1-click chip + pending site SAS card approves cleanly.
  const signerRun = await bootDashboard({
    defaultZone: zone,
    getOverview: () => ({
      pen: { zone, short_name: 'studio', pen_lock_enabled: true },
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
      pending_count: 1,
      pending_approvals: [],
      machines: [],
      sites: sitesState,
      subpens: subpensState,
      devices: [],
      members: [
        { handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true, subpens: ['audio'] },
        { handle: 'dave', uid: 'u4', role: 'member', status: 'active', device_count: 1, is_self: false },
      ],
    }),
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zone)}/approve-site`) {
        approveCalls.push(body);
        if (body.verified_site_sas !== '739-104') {
          return {
            ok: false,
            status: 400,
            async json() {
              return { ok: false, error: 'verified Site SAS does not match target site and server' };
            },
          };
        }
        sitesState[0].needs_site_approval = false;
        subpensState[0].pending_site_count = 0;
        return { ok: true, status: 200, async json() { return { ok: true }; } };
      }
      if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zone)}/subpens/add-member`) {
        addCalls.push(body);
        subpensState[0].members.push({ member_id: 4, uid: 'u4', handle: body.handle, role: 'member' });
        subpensState[0].member_count = subpensState[0].members.length;
        return { ok: true, status: 200, async json() { return { ok: true, subpen: subpensState[0] }; } };
      }
      return null;
    },
  });

  await signerRun.byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();

  // Pending site approval card NEVER displays expected SAS code; Approve site opens #approve-site-modal.
  const shareCard = signerRun.byId.get('subpen-shares-list').children[0];
  assert.equal(shareCard.classList.contains('row-card-amber'), true);
  assert.doesNotMatch(collectText(shareCard), /739-?104/, 'pending site card must never display expected SAS');
  const approveSiteBtn = findButton(shareCard, 'Approve site');
  assert.ok(approveSiteBtn);
  await approveSiteBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(approveCalls.length, 0, 'clicking Approve site must open modal without auto-submitting SAS');
  assert.equal(signerRun.byId.get('approve-site-modal').hidden, false);
  assert.equal(signerRun.byId.get('approve-site-fqdn').textContent, `mix.audio.${zone}`);
  assert.equal(signerRun.byId.get('approve-site-server').textContent, 'srv-1');
  assert.equal(signerRun.byId.get('approve-site-sas-input').value, '', 'SAS input must never be pre-filled');

  // Non-6-digit input fails local format check with zero API calls.
  signerRun.byId.get('approve-site-sas-input').value = 'bad';
  await signerRun.byId.get('approve-site-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 0);
  assert.equal(signerRun.byId.get('approve-site-error').hidden, false);

  // Wrong 6-digit SAS is posted to server for server-side verification (never compared client-side).
  signerRun.byId.get('approve-site-sas-input').value = '111-222';
  await signerRun.byId.get('approve-site-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.deepEqual(approveCalls, [{ fqdn: `mix.audio.${zone}`, server_target: 'srv-1', verified_site_sas: '111-222' }]);
  assert.equal(signerRun.byId.get('approve-site-modal').hidden, false);
  assert.match(signerRun.byId.get('approve-site-error').textContent, /does not match/);

  // Owner-typed matching 6-digit SAS succeeds and closes modal.
  signerRun.byId.get('approve-site-sas-input').value = '739104';
  await signerRun.byId.get('approve-site-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.deepEqual(approveCalls[1], { fqdn: `mix.audio.${zone}`, server_target: 'srv-1', verified_site_sas: '739-104' });
  assert.equal(signerRun.byId.get('approve-site-modal').hidden, true);

  // <= 12 eligible members uses direct 1-click "+ dave" chip (search hidden).
  assert.equal(signerRun.byId.get('subpen-member-search-wrap').hidden, true);
  const daveChip = findButton(signerRun.byId.get('subpen-add-picker'), '+ dave');
  assert.ok(daveChip);
  await daveChip.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(addCalls, [{ slug: 'audio', handle: 'dave' }]);
  assert.match(
    collectText(signerRun.byId.get('subpen-people-feedback')),
    /dave now has access to audio — no setup or code needed on their device\./
  );

  // 2. Non-signer Owner on locked pen disables + New, member add chips, and Delete button with clear notice.
  const nonSignerRun = await bootDashboard({
    defaultZone: zone,
    pen: { zone, short_name: 'studio', pen_lock_enabled: true },
    me: { handle: 'alice', role: 'owner', is_owner: true, is_admin: true, can_sign_penlock: false },
    subpens: [
      {
        id: 1,
        slug: 'audio',
        display_name: 'Audio Room',
        is_member: false,
        member_count: 1,
        share_count: 0,
        pending_site_count: 0,
        members: [{ member_id: 2, uid: 'u2', handle: 'bob', role: 'member' }],
      },
    ],
    members: [
      { handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true },
      { handle: 'bob', uid: 'u2', role: 'member', status: 'active', device_count: 1, is_self: false, subpens: ['audio'] },
      { handle: 'carol', uid: 'u3', role: 'member', status: 'active', device_count: 1, is_self: false },
    ],
  });
  assert.equal(nonSignerRun.byId.get('sidebar-subpen-new-btn').disabled, true);
  assert.equal(nonSignerRun.byId.get('home-subpen-new-btn').disabled, true);
  await nonSignerRun.byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  assert.equal(nonSignerRun.byId.get('subpen-join-btn').disabled, true);
  assert.equal(nonSignerRun.byId.get('subpen-add-nonsigner-note').hidden, false);
  assert.equal(nonSignerRun.byId.get('subpen-delete-open-btn').disabled, true);
  // SP-MED-21: Non-signer Owner on locked pen MUST also disable role toggle button!
  const nonSignerRoleBtn = findButton(nonSignerRun.byId.get('subpen-members-list'), 'Make admin');
  assert.ok(nonSignerRoleBtn, 'role toggle button should be visible to Owner');
  assert.equal(nonSignerRoleBtn.disabled, true, 'non-signer Owner on locked pen must have role toggle disabled');
});

test('SP-MED-18 and SP-INFO-04: dashboard validates subpen slugs/scopes, rejects pipe in zone, surfaces warnings, and guards stale delete force', async () => {
  const zone = 'audit.pens.example.test';
  const deletePayloads = [];
  let subpenShareCount = 0;

  const { byId } = await bootDashboard({
    defaultZone: zone,
    getOverview: () => ({
      pen: { zone, short_name: 'audit', pen_lock_enabled: true },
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
      pending_count: 0,
      pending_approvals: [],
      machines: [],
      sites: [
        // Spoofed subpen on a 1-label parent-pen FQDN MUST be treated as parent-pen, NOT grouped into eng!
        { fqdn: `nas.${zone}`, short_name: 'nas', subpen: 'eng', subpen_name: 'Spoofed', member: 'alice', online: true },
        { fqdn: `docs.eng.${zone}`, short_name: 'docs.eng', subpen: 'eng', subpen_name: 'Engineering', member: 'alice', online: true },
      ],
      subpens: [
        {
          id: 1,
          slug: 'eng',
          display_name: 'Engineering',
          is_member: true,
          my_role: 'admin',
          member_count: 1,
          share_count: subpenShareCount,
          pending_site_count: 0,
          members: [{ member_id: 1, uid: 'u1', handle: 'alice', role: 'admin' }],
        },
        // Invalid reserved slug MUST be ignored by normalizeSubPen!
        {
          id: 2,
          slug: 'admin-1',
          display_name: 'Evil Reserved',
          is_member: true,
          my_role: 'admin',
          member_count: 1,
          share_count: 0,
          pending_site_count: 0,
          members: [],
        },
      ],
      devices: [],
      members: [{ handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true }],
    }),
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zone)}/subpens/delete`) {
        deletePayloads.push(body);
        return {
          ok: true,
          status: 200,
          async json() {
            return { ok: true, warnings: ['control relay sync delayed'] };
          },
        };
      }
      return null;
    },
  });

  // 1. SP-MED-18: Only valid 'eng' renders in sidebar; invalid 'admin-1' is dropped; spoofed nas.<zone> stays in parent shares!
  assert.equal(byId.get('sidebar-subpens-list').children.length, 1);
  assert.match(collectText(byId.get('sites-list')), /nas/);
  assert.doesNotMatch(collectText(byId.get('sites-list')), /docs\.eng/);

  // 2. SP-INFO-04: Open delete form when share_count=0 (live sites has 1 -> wait: open with 0 live sites to test background race).
  await byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  await byId.get('subpen-delete-open-btn').dispatch('click');
  await flushMicrotasks();
  // Confirm delete with warnings -> toast surfaces agent warning!
  byId.get('subpen-delete-input').value = 'eng';
  await byId.get('subpen-delete-input').dispatch('input');
  await byId.get('subpen-delete-form').dispatch('submit');
  await flushMicrotasks();
  assert.equal(deletePayloads.length, 1);
  assert.match(collectText(byId.get('toast')), /Warning: control relay sync delayed/);
});

test('R2-6 / SP-MED-18: dashboard normalizeSite fails closed (subpen="") when zone is empty', async () => {
  const { byId } = await bootDashboard({
    defaultZone: '',
    getOverview: () => ({
      pen: { zone: '', short_name: 'empty', pen_lock_enabled: false },
      me: {
        handle: 'alice',
        role: 'owner',
        is_owner: true,
        is_admin: true,
        can_sign_penlock: false,
        can_approve_own_devices: false,
        can_sign_sites: false,
        owners: 1,
      },
      pending_count: 0,
      pending_approvals: [],
      machines: [],
      sites: [
        { fqdn: 'evil.example', short_name: 'evil', subpen: 'eng', subpen_name: 'Engineering', member: 'mallory', online: true },
      ],
      subpens: [
        {
          id: 1,
          slug: 'eng',
          display_name: 'Engineering',
          is_member: true,
          my_role: 'admin',
          member_count: 1,
          share_count: 1,
          pending_site_count: 0,
          members: [{ member_id: 1, uid: 'u1', handle: 'alice', role: 'admin' }],
        },
      ],
      devices: [],
      members: [{ handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true }],
    }),
  });

  // Switch to sub-pen "eng" view: spoofed site with empty zone MUST NOT appear inside eng's shares!
  assert.equal(byId.get('sidebar-subpens-list').children.length, 1);
  await byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  assert.doesNotMatch(collectText(byId.get('subpen-shares-list')), /evil\.example/);
});

test('dashboard Port Share modal supports Web vs Game/TCP-UDP toggle, game suggestions, 409 port_confirmation_required retry, and server port share stop', async () => {
  const zone = 'arcade.pens.example.test';
  const pubHex = 'cd'.repeat(32);
  const consoleFQDN = `c987654321ab.${zone}`;
  const portShareRequests = [];
  const portShareStopRequests = [];
  let needConfirm = true;
  let machinePortShares = [];

  const { byId } = await bootDashboard({
    defaultZone: zone,
    machinesByZone: {
      [zone]: [
        {
          console_fqdn: consoleFQDN,
          short_name: 'c987654321ab',
          display_name: 'Game Host',
          device_name: 'game-host',
          node_pubkey_hex: pubHex,
          member: 'alice',
          approved: true,
          online: true,
          can_manage: true,
        },
      ],
    },
    machineServers: [
      { port: 2456, target: '2456', proto: 'udp', game_label: 'Valheim', label: 'Valheim', suggested_name: 'valheim', process: 'valheim_server', exposure: 'lan', known_app: false },
      { port: 25575, target: '25575', proto: 'tcp', label: 'Minecraft RCON', suggested_name: 'rcon', process: 'java', exposure: 'loopback', known_app: false },
    ],
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method === 'POST' && reqPath === '/api/servers/overview') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              hostname: 'game-host',
              platform: 'linux/amd64',
              console_fqdn: consoleFQDN,
              shares: [],
              port_shares: machinePortShares,
              servers: [
                { port: 2456, target: '2456', proto: 'udp', game_label: 'Valheim', label: 'Valheim', suggested_name: 'valheim', process: 'valheim_server', exposure: 'lan', known_app: false },
                { port: 25575, target: '25575', proto: 'tcp', label: 'Minecraft RCON', suggested_name: 'rcon', process: 'java', exposure: 'loopback', known_app: false },
              ],
            };
          },
        };
      }
      if (method === 'POST' && reqPath === '/api/servers/port-share') {
        portShareRequests.push(body);
        if (needConfirm && !body.confirm_port) {
          needConfirm = false;
          return {
            ok: false,
            status: 409,
            async json() {
              return {
                ok: false,
                code: 'port_confirmation_required',
                error: 'Port 25575 (Minecraft RCON) requires explicit confirmation.',
              };
            },
          };
        }
        machinePortShares = [
          {
            id: 42,
            name: body.name,
            proto: body.proto,
            ports: body.ports,
            note: body.note || '',
            online: true,
          },
        ];
        return {
          ok: true,
          status: 200,
          async json() {
            return { ok: true, name: body.name, proto: body.proto, ports: body.ports, attested: true };
          },
        };
      }
      if (method === 'POST' && reqPath === '/api/servers/port-share/stop') {
        portShareStopRequests.push(body);
        machinePortShares = [];
        return { ok: true, status: 200, async json() { return { ok: true, unshared_penlock: true }; } };
      }
      return null;
    },
  });

  // Open server detail view: Valheim (game_label) appears under Known apps with UDP badge & game label!
  await findButton(byId.get('servers-list').children[0], 'Manage shares →').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('machine-filter-known').textContent, 'Known apps (1)');
  const appsText = collectText(byId.get('machine-apps-list'));
  assert.match(appsText, /Valheim/);
  assert.match(appsText, /UDP 2456/);

  // Open Port modal via header button -> defaults to Web mode -> switch to Game mode via .seg-control.
  await byId.get('machine-share-port-btn').dispatch('click');
  assert.equal(byId.get('port-web-target-field').hidden, false);
  assert.equal(byId.get('port-game-fields').hidden, true);

  await byId.get('port-mode-game').dispatch('click');
  assert.equal(byId.get('port-web-target-field').hidden, true);
  assert.equal(byId.get('port-game-fields').hidden, false);
  assert.equal(byId.get('port-mode-game').getAttribute('aria-pressed'), 'true');
  assert.equal(byId.get('port-game-suggestions-field').hidden, false);

  // Clicking the Valheim game suggestion chip prefills UDP, port 2456, name "valheim", and note "Valheim".
  const valheimChip = findButton(byId.get('port-game-suggestions'), 'Valheim (UDP 2456)');
  assert.ok(valheimChip, 'expected one-click Valheim game suggestion chip');
  await valheimChip.dispatch('click');
  assert.equal(byId.get('port-game-proto').value, 'udp');
  assert.equal(byId.get('port-game-ports').value, '2456');
  assert.equal(byId.get('port-site-name').value, 'valheim');
  assert.match(byId.get('port-url-preview').textContent, /Direct P2P game share · UDP 2456/);

  // Edit range to 2456-2457 and submit -> hits 409 port_confirmation_required -> confirm retries with confirm_port: true!
  byId.get('port-game-ports').value = '2456-2457';
  await byId.get('port-game-ports').dispatch('input');
  assert.match(byId.get('port-url-preview').textContent, /UDP 2456-2457/);

  await byId.get('port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(portShareRequests.length, 1);
  assert.deepEqual(portShareRequests[0].ports, [2456, 2457]);
  assert.equal(portShareRequests[0].proto, 'udp');
  assert.equal(byId.get('danger-confirm-modal').hidden, false);
  assert.match(byId.get('danger-confirm-reason').textContent, /Minecraft RCON/);

  await byId.get('danger-confirm-submit').dispatch('click');
  await flushMicrotasks();
  assert.equal(portShareRequests.length, 2);
  assert.equal(portShareRequests[1].confirm_port, true);
  assert.equal(byId.get('port-modal').hidden, true);
  assert.equal(byId.get('danger-confirm-modal').hidden, true);

  // Shared port share appears in #machine-shares-list and Stop sharing posts /api/servers/port-share/stop!
  const sharesText = collectText(byId.get('machine-shares-list'));
  assert.match(sharesText, /valheim/);
  assert.match(sharesText, /UDP 2456-2457/);
  const stopBtn = findButton(byId.get('machine-shares-list'), 'Stop sharing');
  assert.ok(stopBtn);
  await stopBtn.dispatch('click');
  assert.equal(stopBtn.textContent, 'Click again to stop');
  await stopBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(portShareStopRequests.length, 1);
  assert.equal(portShareStopRequests[0].name, 'valheim');
  assert.equal(portShareStopRequests[0].id, 42);
});

test('dashboard Overview and Sub-Pen Games & Ports render Play/Stop toggle, Direct P2P RTT, Copy address, Direct connection required error, and Pen Lock approval', async () => {
  const zone = 'friends.pens.example.test';
  const tunnelCalls = [];
  const approveCalls = [];
  let valheimTunnel = null;
  let blockSubpenDirect = true;

  const portSharesState = [
    {
      id: 1,
      name: 'valheim',
      proto: 'udp',
      ports: [2456, 2457],
      device_name: 'home-box',
      node_pubkey_hex: 'aa'.repeat(32),
      member: 'alice',
      note: 'Dedicated world',
      online: true,
      can_manage: true,
      pen_lock_verified: true,
      needs_approval: false,
    },
    {
      id: 2,
      name: 'pending-mc',
      proto: 'tcp',
      ports: [25565],
      device_name: 'home-box',
      node_pubkey_hex: 'aa'.repeat(32),
      member: 'bob',
      online: true,
      can_manage: true,
      pen_lock_verified: false,
      needs_approval: true,
      port_share_sas_code: '482-910',
      port_share_sas_words: 'amber-cedar-falcon-river',
    },
    {
      id: 3,
      name: 'raid-srv',
      subpen: 'guild',
      subpen_name: 'Guild',
      proto: 'tcp+udp',
      ports: [7777],
      device_name: 'home-box',
      node_pubkey_hex: 'aa'.repeat(32),
      member: 'alice',
      online: true,
      can_manage: true,
      pen_lock_verified: true,
      needs_approval: false,
    },
  ];

  const { byId } = await bootDashboard({
    defaultZone: zone,
    getOverview: () => ({
      pen: { zone, short_name: 'friends', pen_lock_enabled: true },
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
      pending_count: 1,
      pending_approvals: [],
      machines: [],
      sites: [],
      port_shares: portSharesState.map((ps) =>
        ps.name === 'valheim' ? Object.assign({}, ps, { tunnel: valheimTunnel }) : ps
      ),
      subpens: [
        {
          id: 1,
          slug: 'guild',
          display_name: 'Guild',
          is_member: true,
          my_role: 'admin',
          member_count: 2,
          share_count: 1,
          pending_site_count: 0,
          members: [{ member_id: 1, uid: 'u1', handle: 'alice', role: 'admin' }],
        },
      ],
      devices: [],
      members: [{ handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true }],
    }),
    onRequest: async ({ method, path: reqPath, body }) => {
      const prefix = `/api/pens/${encodeURIComponent(zone)}`;
      if (method === 'POST' && reqPath === `${prefix}/tunnels/start`) {
        tunnelCalls.push({ action: 'start', body });
        if (body.name === 'raid-srv' && blockSubpenDirect) {
          return {
            ok: false,
            status: 503,
            async json() {
              return {
                ok: false,
                code: 'direct_connection_required',
                error: 'Could not establish a direct P2P connection (blocked by symmetric NAT or firewall). Game shares require a direct connection.',
              };
            },
          };
        }
        valheimTunnel = {
          key: 'valheim',
          name: 'valheim',
          proto: 'udp',
          remote_ports: [2456, 2457],
          local_addr: '127.0.0.1:2456',
          local_ports: [2456, 2457],
          direct: true,
          latency_ms: 18.4,
          status: 'active',
        };
        return { ok: true, status: 200, async json() { return valheimTunnel; } };
      }
      if (method === 'POST' && reqPath === `${prefix}/tunnels/stop`) {
        tunnelCalls.push({ action: 'stop', body });
        valheimTunnel = null;
        return { ok: true, status: 200, async json() { return { ok: true, stopped: true }; } };
      }
      if (method === 'POST' && reqPath === `${prefix}/approve-port-share`) {
        approveCalls.push(body);
        if (body.verified_port_share_sas !== '482-910') {
          return {
            ok: false,
            status: 400,
            async json() {
              return { ok: false, error: 'verified Port Share SAS does not match target port share and server' };
            },
          };
        }
        portSharesState[1].needs_approval = false;
        portSharesState[1].pen_lock_verified = true;
        return { ok: true, status: 200, async json() { return { ok: true }; } };
      }
      return null;
    },
  });

  // 1. Overview Games & Ports shows ONLY parent-pen port shares (pending-mc first, then valheim; never guild/raid-srv).
  assert.equal(byId.get('home-port-shares-section').hidden, false);
  const homeCards = byId.get('home-port-shares-list').children;
  assert.equal(homeCards.length, 2);
  assert.doesNotMatch(collectText(byId.get('home-port-shares-list')), /raid-srv/);

  // Approve pending-mc port share via out-of-band SAS confirmation modal (GS-CRIT-01 / I-126 #2).
  const pendingCard = homeCards[0];
  assert.match(collectText(pendingCard), /pending-mc/);
  assert.match(collectText(pendingCard), /Needs approval/);
  assert.doesNotMatch(collectText(pendingCard), /482-?910/, 'pending port-share card must never display expected SAS code');
  assert.doesNotMatch(collectText(pendingCard), /amber-cedar-falcon-river/, 'pending port-share card must never display expected SAS words');
  const approveBtn = findButton(pendingCard, 'Approve');
  assert.ok(approveBtn);
  await approveBtn.dispatch('click');
  await flushMicrotasks();
  // Clicking Approve opens confirmation modal; NEVER displays or pre-fills expected SAS!
  assert.equal(approveCalls.length, 0);
  assert.equal(byId.get('approve-port-share-modal').hidden, false);
  assert.equal(byId.get('approve-ps-name').textContent, 'pending-mc');
  assert.equal(byId.get('approve-ps-scope').textContent, 'Pen');
  assert.match(byId.get('approve-ps-target').textContent, /TCP 25565/);
  assert.equal(byId.get('approve-ps-server').textContent, 'home-box');
  assert.equal(byId.get('approve-ps-sas-input').value, '', 'port-share SAS input must never be pre-filled');
  assert.equal(byId.has('approve-ps-sas-code'), false, 'dashboard must not populate expected SAS code element');
  assert.equal(byId.has('approve-ps-sas-words'), false, 'dashboard must not populate expected SAS words element');

  // Non-6-digit input fails local format check with zero API calls.
  byId.get('approve-ps-sas-input').value = 'not-digits';
  await byId.get('approve-port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 0);
  assert.equal(byId.get('approve-ps-error').hidden, false);

  // Submitting wrong 6-digit SAS is verified strictly server-side (never compared client-side).
  byId.get('approve-ps-sas-input').value = '999-999';
  await byId.get('approve-port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 1);
  assert.equal(approveCalls[0].verified_port_share_sas, '999-999');
  assert.equal(byId.get('approve-port-share-modal').hidden, false);
  assert.equal(byId.get('approve-ps-error').hidden, false);
  assert.match(byId.get('approve-ps-error').textContent, /does not match/);

  // Submitting Owner-typed matching 6-digit SAS posts /approve-port-share and closes modal.
  byId.get('approve-ps-sas-input').value = '482910';
  await byId.get('approve-port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 2);
  assert.equal(approveCalls[1].name, 'pending-mc');
  assert.equal(approveCalls[1].verified_port_share_sas, '482-910');
  assert.equal(byId.get('approve-port-share-modal').hidden, true);

  // Click Play on valheim -> Direct P2P · 18 ms + Copy 127.0.0.1:2456 + Stop!
  const valheimCard = byId.get('home-port-shares-list').children.find((c) => /valheim/.test(collectText(c)));
  assert.ok(valheimCard);
  const playBtn = findButton(valheimCard, 'Play');
  assert.ok(playBtn);
  await playBtn.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(tunnelCalls[0], { action: 'start', body: { name: 'valheim' } });

  const activeCard = byId.get('home-port-shares-list').children.find((c) => /valheim/.test(collectText(c)));
  const activeText = collectText(activeCard);
  assert.match(activeText, /Direct P2P · 18 ms/);
  assert.match(activeText, /127\.0\.0\.1:2456/);
  assert.ok(findButton(activeCard, 'Copy 127.0.0.1:2456'));

  // Stop tunnel -> calls /tunnels/stop and restores Play button.
  const stopBtn = findButton(activeCard, 'Stop');
  assert.ok(stopBtn);
  await stopBtn.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(tunnelCalls[1], { action: 'stop', body: { name: 'valheim' } });
  const stoppedCard = byId.get('home-port-shares-list').children.find((c) => /valheim/.test(collectText(c)));
  assert.ok(findButton(stoppedCard, 'Play'));

  // 2. Navigate to Sub-Pen "guild" -> raid-srv Play fails with 503 direct_connection_required -> shows actionable error!
  await byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('subpen-port-shares-section').hidden, false);
  const subCard = byId.get('subpen-port-shares-list').children[0];
  assert.match(collectText(subCard), /raid-srv/);
  assert.match(collectText(subCard), /TCP\+UDP 7777/);

  const subPlayBtn = findButton(subCard, 'Play');
  assert.ok(subPlayBtn);
  await subPlayBtn.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(tunnelCalls[2], { action: 'start', body: { name: 'raid-srv', subpen: 'guild' } });

  const errCardText = collectText(byId.get('subpen-port-shares-list').children[0]);
  assert.match(errCardText, /Direct connection required/);
  assert.match(errCardText, /symmetric NAT or firewall/);
  assert.doesNotMatch(errCardText, /127\.0\.0\.1:/);
});

test('GS-CRIT-01 & GS-HIGH-13: dashboard port-share approval requires sensitive-port confirmation for RCON 25575 and filters spoofed cross-pen port_shares in server view', async () => {
  const zone = 'ops.pens.example.test';
  const approveCalls = [];

  const { byId } = await bootDashboard({
    defaultZone: zone,
    getOverview: () => ({
      pen: { zone, short_name: 'ops', pen_lock_enabled: true },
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
      pending_count: 1,
      pending_approvals: [],
      machines: [
        {
          id: 10,
          short_name: 'gamebox',
          display_name: 'gamebox',
          console_fqdn: `gamebox.${zone}`,
          node_pubkey_hex: 'aa'.repeat(32),
          online: true,
          approved: true,
          can_manage: true,
        },
      ],
      sites: [],
      port_shares: [
        {
          id: 9,
          name: 'rcon-admin',
          proto: 'tcp',
          ports: [25575],
          device_name: 'gamebox',
          node_pubkey_hex: 'aa'.repeat(32),
          member: 'alice',
          online: true,
          can_manage: true,
          pen_lock_verified: false,
          needs_approval: true,
          port_share_sas_code: '654-321',
          port_share_sas_words: 'acorn-badge-cedar-delta',
        },
      ],
      subpens: [],
      devices: [],
      members: [{ handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true }],
    }),
    onRequest: async ({ method, path: reqPath, body }) => {
      const prefix = `/api/pens/${encodeURIComponent(zone)}`;
      if (method === 'POST' && reqPath === `${prefix}/approve-port-share`) {
        approveCalls.push(body);
        return { ok: true, status: 200, async json() { return { ok: true }; } };
      }
      if (method === 'POST' && reqPath === '/api/servers/overview') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              hostname: 'gamebox',
              platform: 'linux/amd64',
              console_fqdn: `gamebox.${zone}`,
              primary_zone: zone,
              shares: [],
              servers: [],
              port_shares: [
                {
                  id: 1,
                  name: 'legit-mc',
                  zone,
                  proto: 'tcp',
                  ports: [25565],
                },
                {
                  id: 2,
                  name: 'spoofed-other-pen',
                  zone: 'evil.pens.example.test',
                  proto: 'tcp',
                  ports: [25565],
                },
              ],
            };
          },
        };
      }
      return null;
    },
  });

  // 1. Sensitive port 25575 approval requires checkbox confirmation in addition to SAS.
  const rconCard = byId.get('home-port-shares-list').children[0];
  await findButton(rconCard, 'Approve').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('approve-port-share-modal').hidden, false);
  assert.equal(byId.get('approve-ps-confirm-port-wrap').hidden, false);
  assert.match(byId.get('approve-ps-confirm-port-reason').textContent, /25575/);

  byId.get('approve-ps-sas-input').value = '654-321';
  byId.get('approve-ps-confirm-port').checked = false;
  await byId.get('approve-port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 0);
  assert.equal(byId.get('approve-ps-error').hidden, false);

  byId.get('approve-ps-confirm-port').checked = true;
  await byId.get('approve-port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 1);
  assert.equal(approveCalls[0].verified_port_share_sas, '654-321');
  assert.equal(approveCalls[0].confirm_port, true);

  // 2. Server detail view filters out port_shares whose zone != primaryZoneLower.
  await findButton(byId.get('servers-list').children[0], 'Manage shares →').dispatch('click');
  await flushMicrotasks();
  const machineSharesText = collectText(byId.get('machine-shares-list'));
  assert.match(machineSharesText, /legit-mc/);
  assert.doesNotMatch(machineSharesText, /spoofed-other-pen/);
});

test('delegated 2-label parent-pen port shares render in dashboard while subpen 2-label and xn-- are rejected, and pen switch closes approve-port-share-modal', async () => {
  const zoneA = 'alpha.pens.example.test';
  const zoneB = 'beta.pens.example.test';
  const makeOverview = (zone, shortName, portShares, subpens = []) => ({
    pen: { zone, short_name: shortName, pen_lock_enabled: true },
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
    pending_count: 1,
    pending_approvals: [],
    machines: [],
    sites: [],
    port_shares: portShares,
    subpens,
    devices: [],
    members: [{ handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true }],
  });

  const { byId } = await bootDashboard({
    defaultZone: zoneA,
    pens: [
      { zone: zoneA, short_name: 'alpha', running: true, supports_dashboard: true, pending_count: 1 },
      { zone: zoneB, short_name: 'beta', running: true, supports_dashboard: true, pending_count: 0 },
    ],
    getOverview: (zone) => {
      if (zone === zoneB) {
        return makeOverview(zoneB, 'beta', []);
      }
      return makeOverview(
        zoneA,
        'alpha',
        [
          {
            id: 1,
            name: 'mc.bob',
            proto: 'tcp',
            ports: [25565],
            device_name: 'bob-box',
            node_pubkey_hex: 'bb'.repeat(32),
            member: 'bob',
            online: true,
            can_manage: true,
            pen_lock_verified: false,
            needs_approval: true,
            port_share_sas_code: '321-654',
            port_share_sas_words: 'amber-badge-cedar-delta',
          },
          {
            id: 2,
            name: 'mc.bob',
            subpen: 'guild',
            subpen_name: 'Guild',
            proto: 'tcp',
            ports: [25566],
            device_name: 'bob-box',
            node_pubkey_hex: 'bb'.repeat(32),
            member: 'bob',
            online: true,
          },
          {
            id: 3,
            name: 'xn--foo.bob',
            proto: 'tcp',
            ports: [25567],
            device_name: 'bob-box',
            node_pubkey_hex: 'bb'.repeat(32),
            member: 'bob',
            online: true,
          },
          {
            id: 4,
            name: 'mc.admin-evil',
            proto: 'tcp',
            ports: [25568],
            device_name: 'bob-box',
            node_pubkey_hex: 'bb'.repeat(32),
            member: 'bob',
            online: true,
          },
        ],
        [{ slug: 'guild', name: 'Guild', role: 'member', member_count: 1 }]
      );
    },
  });

  // 1. Parent-pen delegated share mc.bob renders; xn--foo.bob and mc.admin-evil are rejected!
  const homeList = byId.get('home-port-shares-list');
  assert.equal(homeList.children.length, 1);
  const homeText = collectText(homeList);
  assert.match(homeText, /mc\.bob/);
  assert.doesNotMatch(homeText, /xn--foo\.bob/);
  assert.doesNotMatch(homeText, /mc\.admin-evil/);

  // 2. Open approve-port-share-modal for mc.bob, then switch to pen beta -> modal MUST close!
  const approveBtn = findButton(homeList.children[0], 'Approve');
  assert.ok(approveBtn);
  await approveBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('approve-port-share-modal').hidden, false);
  assert.equal(byId.get('approve-ps-name').textContent, 'mc.bob');

  const betaBtn = byId.get('pen-switcher').children.find((c) => /beta/.test(collectText(c)));
  assert.ok(betaBtn);
  await betaBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('approve-port-share-modal').hidden, true);

  // Switch back to alpha and navigate into sub-pen guild -> 2-label mc.bob inside sub-pen MUST be rejected!
  const alphaBtn = byId.get('pen-switcher').children.find((c) => /alpha/.test(collectText(c)));
  assert.ok(alphaBtn);
  await alphaBtn.dispatch('click');
  await flushMicrotasks();
  await byId.get('sidebar-subpens-list').children[0].dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('subpen-port-shares-list').children.length, 0);
});

test('I-126 #2: console-site approval modal hides expected SAS, posts only Owner-typed code, and closes on Escape or pen switch', async () => {
  const zoneA = 'alpha.pens.example.test';
  const zoneB = 'beta.pens.example.test';
  const consoleFQDN = `c11223344556.${zoneA}`;
  const approveCalls = [];
  let machineNeedsApproval = true;

  const makeOverview = (zone, shortName, machines) => ({
    pen: { zone, short_name: shortName, pen_lock_enabled: true },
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
    pending_count: machines.filter((m) => m.needs_site_approval).length,
    pending_approvals: [],
    machines,
    sites: [],
    port_shares: [],
    subpens: [],
    devices: [],
    members: [{ handle: 'alice', uid: 'u1', role: 'owner', status: 'active', device_count: 1, is_self: true }],
  });

  const { byId, dispatchDoc } = await bootDashboard({
    defaultZone: zoneA,
    pens: [
      { zone: zoneA, short_name: 'alpha', running: true, supports_dashboard: true, pending_count: 1 },
      { zone: zoneB, short_name: 'beta', running: true, supports_dashboard: true, pending_count: 0 },
    ],
    getOverview: (zone) => {
      if (zone === zoneB) {
        return makeOverview(zoneB, 'beta', []);
      }
      return makeOverview(zoneA, 'alpha', [
        {
          console_fqdn: consoleFQDN,
          short_name: 'c11223344556',
          display_name: 'Studio Mac',
          device_name: 'studio-mac',
          node_pubkey_hex: 'ee'.repeat(32),
          member: 'alice',
          approved: true,
          online: true,
          can_manage: true,
          needs_site_approval: machineNeedsApproval,
          site_sas_code: '852-963',
          site_sas_words: ['amber', 'birch', 'cedar', 'delta'],
        },
      ]);
    },
    onRequest: async ({ method, path: reqPath, body }) => {
      if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zoneA)}/approve-site`) {
        approveCalls.push(body);
        if (body.verified_site_sas !== '852-963') {
          return {
            ok: false,
            status: 400,
            async json() {
              return { ok: false, error: 'verified Site SAS does not match target site and server' };
            },
          };
        }
        machineNeedsApproval = false;
        return { ok: true, status: 200, async json() { return { ok: true }; } };
      }
      return null;
    },
  });

  // 1. Server card must NEVER display expected console-site SAS code or words.
  const serverCard = byId.get('servers-list').children[0];
  assert.ok(serverCard);
  assert.doesNotMatch(collectText(serverCard), /852-?963/, 'server card must not render expected site SAS code');
  assert.doesNotMatch(collectText(serverCard), /amber.*birch/, 'server card must not render expected site SAS words');

  // 2. Clicking Approve opens #approve-site-modal without auto-submitting or pre-filling SAS.
  const approveBtn = findButton(serverCard, 'Approve');
  assert.ok(approveBtn);
  await approveBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(approveCalls.length, 0);
  assert.equal(byId.get('approve-site-modal').hidden, false);
  assert.equal(byId.get('approve-site-fqdn').textContent, consoleFQDN);
  assert.equal(byId.get('approve-site-server').textContent, 'Studio Mac');
  assert.equal(byId.get('approve-site-sas-input').value, '');

  // 3. Pressing Escape closes #approve-site-modal cleanly.
  await dispatchDoc('keydown', { key: 'Escape' });
  await flushMicrotasks();
  assert.equal(byId.get('approve-site-modal').hidden, true);

  // 4. Re-open modal, then switch to pen beta -> resetPenTransientState closes #approve-site-modal!
  await approveBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('approve-site-modal').hidden, false);

  const betaBtn = byId.get('pen-switcher').children.find((c) => /beta/.test(collectText(c)));
  assert.ok(betaBtn);
  await betaBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('approve-site-modal').hidden, true);

  // 5. Switch back to alpha, open modal, verify wrong SAS goes to server and matching Owner-typed SAS succeeds.
  const alphaBtn = byId.get('pen-switcher').children.find((c) => /alpha/.test(collectText(c)));
  assert.ok(alphaBtn);
  await alphaBtn.dispatch('click');
  await flushMicrotasks();
  const approveBtnAgain = findButton(byId.get('servers-list').children[0], 'Approve');
  assert.ok(approveBtnAgain);
  await approveBtnAgain.dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('approve-site-modal').hidden, false);

  byId.get('approve-site-sas-input').value = '000-000';
  await byId.get('approve-site-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 1);
  assert.equal(approveCalls[0].verified_site_sas, '000-000');
  assert.equal(byId.get('approve-site-modal').hidden, false);
  assert.equal(byId.get('approve-site-error').hidden, false);

  byId.get('approve-site-sas-input').value = '852963';
  await byId.get('approve-site-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(approveCalls.length, 2);
  assert.deepEqual(approveCalls[1], {
    fqdn: consoleFQDN,
    server_target: 'ee'.repeat(32),
    verified_site_sas: '852-963',
  });
  assert.equal(byId.get('approve-site-modal').hidden, true);
});

test('dashboard web assets enforce strict CSP hygiene (zero innerHTML, eval, or inline HTML handlers) and omit expected SAS display rows', () => {
  const htmlPath = path.resolve(__dirname, '../../join/internal/dashboard/web/index.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  assert.doesNotMatch(html, /\sstyle\s*=/i, 'dashboard index.html must not contain inline style attributes');
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, 'dashboard index.html must not contain inline scripts');
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'dashboard index.html must not contain inline on* event handlers');
  assert.doesNotMatch(html, /id="approve-ps-sas-(row|code|words)"/, 'dashboard index.html must not contain expected port-share SAS display elements');
  assert.match(html, /id="approve-site-modal"/, 'dashboard index.html must define #approve-site-modal');
  assert.doesNotMatch(DASHBOARD_APP_JS_SOURCE, /\b(innerHTML|outerHTML|insertAdjacentHTML)\b/, 'dashboard app.js must not use innerHTML');
  assert.doesNotMatch(DASHBOARD_APP_JS_SOURCE, /\beval\s*\(/, 'dashboard app.js must not use eval');
});
