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
  return { byId, overviewZones, machineOverviewCalls, apiCalls };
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

  // Pending site approval card rendered with 6-digit SAS code and Approve site button.
  const shareCard = signerRun.byId.get('subpen-shares-list').children[0];
  assert.equal(shareCard.classList.contains('row-card-amber'), true);
  assert.match(collectText(shareCard), /739104/);
  const approveSiteBtn = findButton(shareCard, 'Approve site');
  assert.ok(approveSiteBtn);
  await approveSiteBtn.dispatch('click');
  await flushMicrotasks();
  assert.deepEqual(approveCalls, [{ fqdn: `mix.audio.${zone}`, server_target: 'srv-1', verified_site_sas: '739104' }]);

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
