import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_JS_PATH = path.resolve(__dirname, '../../join/internal/dashboard/web/app.js');
const APP_JS_SOURCE = fs.readFileSync(APP_JS_PATH, 'utf8');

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
  return root.querySelectorAll('button').find((b) => b.textContent === label) || null;
}

async function flushMicrotasks(rounds = 32) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

async function bootDashboardApp(pendingApprovals, opts = {}) {
  const zone = opts.defaultZone || 'alpha.pens.example.test';
  const pensList = Array.isArray(opts.pens)
    ? opts.pens
    : [
        {
          zone,
          short_name: zone.split('.')[0],
          running: true,
          supports_dashboard: true,
          pending_count: pendingApprovals.length,
        },
      ];
  const machines = Array.isArray(opts.machines) ? opts.machines : [];
  const overviewsByZone = opts.overviewsByZone || {};
  const serversPayload = opts.serversPayload || { servers: [], shares_only_links: {} };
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
  const win = {
    location: {
      protocol: 'https:',
      pathname: '/',
      search: '',
      hash: '',
      origin: `https://my.alice.${zone}`,
      assign() {},
    },
    history: { replaceState() {} },
    sessionStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
  };

  const approveRequests = [];
  const removeDeviceRequests = [];
  const removeSiteRequests = [];
  const machineOverviewRequests = [];
  const machineFoldersRequests = [];
  const machineShareRequests = [];
  const machineStopShareRequests = [];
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
          return {
            default_pen: zone,
            pens: pensList,
          };
        },
      };
    }
    if (method === 'GET' && reqPath === '/api/servers') {
      if (opts.serversHandler) {
        return opts.serversHandler();
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return serversPayload;
        },
      };
    }
    const overviewMatch = method === 'GET' && reqPath.match(/^\/api\/pens\/([^/]+)\/overview$/);
    if (overviewMatch) {
      const reqZone = decodeURIComponent(overviewMatch[1]);
      if (overviewsByZone[reqZone]) {
        return {
          ok: true,
          status: 200,
          async json() {
            return overviewsByZone[reqZone];
          },
        };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            pen: {
              zone: reqZone,
              pen_lock_enabled: true,
              gate_origin: `https://${reqZone.split('.')[0]}.gate.example.test`,
            },
            me: {
              handle: 'alice',
              role: 'owner',
              is_owner: true,
              is_admin: true,
              can_sign_penlock: true,
              can_sign_sites: true,
              owners: 1,
            },
            pending_approvals: reqZone === zone ? pendingApprovals : [],
            machines: reqZone === zone ? machines : [],
            sites: [],
            devices: [],
            members: [],
          };
        },
      };
    }
    if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zone)}/approve-machine`) {
      const payload = JSON.parse(fetchOpts.body);
      approveRequests.push(payload);
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            ok: true,
            console_fqdn: payload.console_fqdn || '',
            console_short_name: payload.console_short_name || '',
            console_approved: Boolean(payload.console_fqdn && payload.verified_console_site_sas),
            display_name: payload.display_name || '',
            warnings: [],
          };
        },
      };
    }
    if (method === 'POST' && /^\/api\/pens\/[^/]+\/remove-device$/.test(reqPath)) {
      const payload = JSON.parse(fetchOpts.body);
      removeDeviceRequests.push(payload);
      return {
        ok: true,
        status: 200,
        async json() {
          return { ok: true, device_id: payload.device_id };
        },
      };
    }
    if (method === 'POST' && /^\/api\/pens\/[^/]+\/remove-site$/.test(reqPath)) {
      const payload = JSON.parse(fetchOpts.body);
      removeSiteRequests.push(payload);
      return {
        ok: true,
        status: 200,
        async json() {
          return { ok: true };
        },
      };
    }
    if (method === 'POST' && (reqPath === '/api/servers/overview' || reqPath === `/api/pens/${encodeURIComponent(zone)}/machine/overview`)) {
      const payload = JSON.parse(fetchOpts.body);
      machineOverviewRequests.push(payload);
      if (opts.machineOverviewHandler) {
        return opts.machineOverviewHandler(payload);
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            console_fqdn: payload.console_fqdn,
            primary_zone: payload.primary_zone || zone,
            shares: [],
            servers: [],
            pens: [
              {
                zone: payload.primary_zone || zone,
                short_name: (payload.primary_zone || zone).split('.')[0],
                primary: true,
                verified_in_pen: true,
                can_share: true,
                pen_locked: true,
              },
            ],
          };
        },
      };
    }
    if (method === 'POST' && (reqPath === '/api/servers/folders' || reqPath === `/api/pens/${encodeURIComponent(zone)}/machine/folders`)) {
      const payload = JSON.parse(fetchOpts.body);
      machineFoldersRequests.push(payload);
      if (opts.machineFoldersHandler) {
        return opts.machineFoldersHandler(payload);
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            root: '/home/alice',
            path: '/home/alice/Photos',
            parent: '/home/alice',
            file_count: 3,
            shortcuts: [{ name: 'Photos', path: '/home/alice/Photos' }],
            dirs: [{ name: '2026', path: '/home/alice/Photos/2026' }],
          };
        },
      };
    }
    if (method === 'POST' && (reqPath === '/api/servers/share' || reqPath === `/api/pens/${encodeURIComponent(zone)}/machine/share`)) {
      const payload = JSON.parse(fetchOpts.body);
      machineShareRequests.push(payload);
      if (opts.machineShareHandler) {
        return opts.machineShareHandler(payload);
      }
      const targetZ = payload.target_zone || payload.primary_zone || zone;
      return {
        ok: true,
        status: 200,
        async json() {
          return { ok: true, fqdn: `${payload.name}.${targetZ}`, attested: true };
        },
      };
    }
    if (method === 'POST' && (reqPath === '/api/servers/stop-share' || reqPath === `/api/pens/${encodeURIComponent(zone)}/machine/stop-share`)) {
      const payload = JSON.parse(fetchOpts.body);
      machineStopShareRequests.push(payload);
      if (opts.machineStopShareHandler) {
        return opts.machineStopShareHandler(payload);
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return { ok: true, unshared_penlock: true };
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
  vm.runInContext(APP_JS_SOURCE, sandbox, { filename: APP_JS_PATH });
  await flushMicrotasks();

  assert.equal(byId.get('auth-banner')?.textContent || '', '', 'unexpected auth banner error during dashboard boot');
  assert.equal(byId.get('pen-unavailable-body')?.textContent || '', '', 'unexpected pen unavailable error during dashboard boot');
  assert.equal(collectText(byId.get('toast')), '', 'unexpected toast error during dashboard boot');

  return {
    byId,
    approveRequests,
    removeDeviceRequests,
    removeSiteRequests,
    machineOverviewRequests,
    machineFoldersRequests,
    machineShareRequests,
    machineStopShareRequests,
  };
}

test('dashboard pending approval card renders and submits single combined console-site SAS for server with console', async () => {
  const { byId, approveRequests } = await bootDashboardApp([
    {
      node_pubkey_hex: 'aa'.repeat(32),
      device_id: 101,
      member_uid: '0195a000-0000-7000-8000-000000000042',
      device_name: 'lab-box',
      handle: 'alice',
      kind: 'server',
      sas_code: '123-456',
      sas_words: ['alpha', 'bravo', 'charlie', 'delta'],
      console_fqdn: 'c123456789ab.alpha.pens.example.test',
      console_short_name: 'c123456789ab',
      console_site_sas_code: '789-012',
      console_site_sas_words: ['echo', 'foxtrot', 'golf', 'hotel'],
      can_reject: true,
    },
  ]);

  const serversList = byId.get('servers-pending-list');
  assert.equal(serversList.children.length, 1, 'expected 1 pending server card');
  const card = serversList.children[0];

  // Exactly ONE verification code rendered: the combined console-site SAS (never the device-only SAS).
  const sasCodes = card.querySelectorAll('.sas-code');
  assert.equal(sasCodes.length, 1, 'server with console must render exactly one .sas-code');
  const renderedSAS = sasCodes[0].textContent;
  assert.equal(renderedSAS, '789-012');

  const sasWords = card.querySelectorAll('.sas-words');
  assert.equal(sasWords.length, 1);
  assert.equal(sasWords[0].textContent, 'echo · foxtrot · golf · hotel');

  const cardText = collectText(card);
  assert.doesNotMatch(cardText, /123-456/, 'must not render separate device-only SAS code');
  assert.doesNotMatch(cardText, /alpha · bravo/, 'must not render separate device-only SAS words');
  assert.doesNotMatch(cardText, /Site check code:/, 'must not render separate Site check code label');

  // Console address rendered cleanly inside .sas-block.
  const sasBlocks = card.querySelectorAll('.sas-block');
  assert.equal(sasBlocks.length, 1);
  assert.match(collectText(sasBlocks[0]), /Console address:/);
  const codeEls = sasBlocks[0].querySelectorAll('code');
  assert.equal(codeEls.length, 1);
  assert.equal(codeEls[0].textContent, 'c123456789ab.alpha.pens.example.test');

  // Clicking Approve submits verified_console_site_sas === exact rendered .sas-code text.
  const approveBtn = findButton(card, 'Approve');
  assert.ok(approveBtn, 'expected Approve button');
  await approveBtn.dispatch('click');
  await flushMicrotasks();

  assert.equal(approveRequests.length, 1);
  const sent = approveRequests[0];
  assert.equal(sent.verified_console_site_sas, renderedSAS, 'verified_console_site_sas must equal exact rendered .sas-code');
  assert.equal(sent.verified_sas, '123-456', 'verified_sas must remain populated for executePenLockApprove');
  assert.equal(sent.console_fqdn, 'c123456789ab.alpha.pens.example.test');
  assert.equal(sent.console_short_name, 'c123456789ab');
  assert.equal(sent.kind, 'server');
});

test('dashboard pending approval card renders device SAS without console address for consoleless server and personal device', async () => {
  const { byId, approveRequests } = await bootDashboardApp([
    {
      node_pubkey_hex: 'bb'.repeat(32),
      device_id: 102,
      member_uid: '0195a000-0000-7000-8000-000000000042',
      device_name: 'backup-nas',
      handle: 'alice',
      kind: 'server',
      sas_code: '234-567',
      sas_words: ['india', 'juliet', 'kilo', 'lima'],
      console_fqdn: '',
      console_short_name: '',
      console_site_sas_code: '',
      console_site_sas_words: '',
      can_reject: true,
    },
    {
      node_pubkey_hex: 'cc'.repeat(32),
      device_id: 103,
      member_uid: '0195a000-0000-7000-8000-000000000042',
      device_name: 'alice-laptop',
      handle: 'alice',
      kind: 'personal',
      sas_code: '345-678',
      sas_words: ['mike', 'november', 'oscar', 'papa'],
      can_reject: true,
    },
  ]);

  // 1. Consoleless server in #servers-pending-list.
  const serversList = byId.get('servers-pending-list');
  assert.equal(serversList.children.length, 1);
  const serverCard = serversList.children[0];
  const serverCodes = serverCard.querySelectorAll('.sas-code');
  assert.equal(serverCodes.length, 1);
  assert.equal(serverCodes[0].textContent, '234-567');
  assert.equal(serverCard.querySelectorAll('.sas-words')[0].textContent, 'india · juliet · kilo · lima');
  assert.doesNotMatch(collectText(serverCard), /Console address:/);
  assert.equal(serverCard.querySelectorAll('.sas-block')[0].querySelectorAll('code').length, 0);

  await findButton(serverCard, 'Approve').dispatch('click');
  await flushMicrotasks();

  // 2. Personal device in #devices-pending-list.
  const devicesList = byId.get('devices-pending-list');
  assert.equal(devicesList.children.length, 1);
  const deviceCard = devicesList.children[0];
  const deviceCodes = deviceCard.querySelectorAll('.sas-code');
  assert.equal(deviceCodes.length, 1);
  assert.equal(deviceCodes[0].textContent, '345-678');
  assert.equal(deviceCard.querySelectorAll('.sas-words')[0].textContent, 'mike · november · oscar · papa');
  assert.match(collectText(deviceCard), /Verify code matches that device:/);
  assert.doesNotMatch(collectText(deviceCard), /Console address:/);
  assert.equal(deviceCard.querySelectorAll('.sas-block')[0].querySelectorAll('code').length, 0);

  await findButton(deviceCard, 'Approve').dispatch('click');
  await flushMicrotasks();

  assert.equal(approveRequests.length, 2);

  assert.equal(approveRequests[0].verified_sas, '234-567');
  assert.equal(Object.prototype.hasOwnProperty.call(approveRequests[0], 'verified_console_site_sas'), false);

  assert.equal(approveRequests[1].verified_sas, '345-678');
  assert.equal(Object.prototype.hasOwnProperty.call(approveRequests[1], 'verified_console_site_sas'), false);
});

test('dashboard pending approval card never submits verified_console_site_sas when consoleSiteSASCode is missing', async () => {
  const { byId, approveRequests } = await bootDashboardApp([
    {
      node_pubkey_hex: 'dd'.repeat(32),
      device_id: 104,
      member_uid: '0195a000-0000-7000-8000-000000000042',
      device_name: 'partial-server',
      handle: 'alice',
      kind: 'server',
      sas_code: '456-789',
      sas_words: ['quebec', 'romeo', 'sierra', 'tango'],
      console_fqdn: 'c99999999999.alpha.pens.example.test',
      console_short_name: 'c99999999999',
      console_site_sas_code: '',
      console_site_sas_words: '',
      can_reject: true,
    },
  ]);

  const card = byId.get('servers-pending-list').children[0];
  const sasCodes = card.querySelectorAll('.sas-code');
  assert.equal(sasCodes.length, 1);
  assert.equal(sasCodes[0].textContent, '456-789');
  assert.doesNotMatch(collectText(card), /Console address:/);

  await findButton(card, 'Approve').dispatch('click');
  await flushMicrotasks();

  assert.equal(approveRequests.length, 1);
  assert.equal(approveRequests[0].verified_sas, '456-789');
  assert.equal(Object.prototype.hasOwnProperty.call(approveRequests[0], 'verified_console_site_sas'), false);
});

test('unlinked shares-only servers render clear CLI hint or Run by attribution, stay non-clickable, and remove via /remove-device', async () => {
  const { byId, removeDeviceRequests, removeSiteRequests, machineOverviewRequests } = await bootDashboardApp([], {
    machines: [
      {
        console_fqdn: 'c123456789ab.alpha.pens.example.test',
        short_name: 'c123456789ab',
        display_name: 'Primary Box',
        device_name: 'primary-box',
        member: 'alice',
        approved: true,
        needs_site_approval: false,
        online: true,
        can_manage: true,
        remove_device_id: 11,
      },
      {
        console_fqdn: '',
        short_name: '',
        display_name: 'backup-nas',
        device_name: 'backup-nas',
        node_pubkey_hex: 'aa'.repeat(32),
        member: 'alice',
        approved: true,
        needs_site_approval: false,
        shares_only: true,
        online: true,
        can_manage: true,
        remove_device_id: 42,
      },
      {
        console_fqdn: '',
        short_name: '',
        display_name: 'bob-nas',
        device_name: 'bob-nas',
        node_pubkey_hex: 'bb'.repeat(32),
        member: 'bob',
        approved: true,
        needs_site_approval: false,
        shares_only: true,
        online: false,
        can_manage: false,
        remove_device_id: null,
      },
    ],
  });

  // Servers view
  const serversList = byId.get('servers-list');
  assert.equal(serversList.children.length, 3, 'expected 3 server cards in #servers-list');

  const consoleCard = serversList.children[0];
  assert.equal(consoleCard.classList.contains('row-card-clickable'), true);
  assert.ok(findButton(consoleCard, 'Manage shares →'));
  assert.doesNotMatch(collectText(consoleCard), /Shares only/);

  const sharesOnlyCard = serversList.children[1];
  assert.equal(sharesOnlyCard.classList.contains('row-card-clickable'), false, 'unlinked own shares-only card must not be clickable');
  const sharesOnlyText = collectText(sharesOnlyCard);
  assert.match(sharesOnlyText, /backup-nas/);
  assert.match(sharesOnlyText, /Online/);
  assert.doesNotMatch(sharesOnlyText, /Shares only/);
  assert.match(sharesOnlyText, /Added by alice/);
  assert.match(sharesOnlyText, /Share folders or apps from Terminal on this computer using/);
  assert.match(sharesOnlyText, /hogman share/);
  assert.equal(findButton(sharesOnlyCard, 'Manage shares →'), null);
  assert.equal(findButton(sharesOnlyCard, 'Approve'), null);
  assert.equal(findButton(sharesOnlyCard, 'Rename'), null);
  const removeBtn = findButton(sharesOnlyCard, 'Remove');
  assert.ok(removeBtn, 'manageable unlinked server card must keep Remove button');

  // Clicking card body must NOT open machine detail view.
  await sharesOnlyCard.dispatch('click', { target: { closest: () => null }, preventDefault() {} });
  await flushMicrotasks();
  assert.equal(machineOverviewRequests.length, 0, 'clicking unlinked shares-only card must not load machine detail');

  // Press-twice Remove calls /remove-device (NOT /remove-site).
  await removeBtn.dispatch('click');
  assert.equal(removeBtn.textContent, 'Click again to remove');
  assert.equal(removeDeviceRequests.length, 0);
  await removeBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(removeDeviceRequests.length, 1);
  assert.deepEqual(removeDeviceRequests[0], { device_id: 42 });
  assert.equal(removeSiteRequests.length, 0);

  // Other member's server shows Offline + "Run by bob" and NO "Shares only" or CLI hint.
  const otherCard = serversList.children[2];
  assert.equal(otherCard.classList.contains('row-card-clickable'), false);
  const otherText = collectText(otherCard);
  assert.match(otherText, /bob-nas/);
  assert.match(otherText, /Offline/);
  assert.match(otherText, /Run by bob/);
  assert.doesNotMatch(otherText, /Shares only/);
  assert.doesNotMatch(otherText, /hogman share/);
  assert.doesNotMatch(otherText, /Stop this server's shares first/);
  assert.equal(findButton(otherCard, 'Remove'), null);

  // Home view summary renders cleanly without manage actions.
  const homeList = byId.get('home-servers-list');
  assert.equal(homeList.children.length, 3);
  const homeSharesOnly = homeList.children[1];
  assert.equal(homeSharesOnly.classList.contains('row-card-clickable'), false);
  assert.match(collectText(homeSharesOnly), /hogman share/);
  assert.equal(findButton(homeSharesOnly, 'Remove'), null);
  assert.equal(findButton(homeSharesOnly, 'Manage shares →'), null);
  assert.match(collectText(homeList.children[2]), /Run by bob/);
});

test('share port and folder modals show spinner, polite status line, and disabled inputs during submit, and clear on error and success', async () => {
  let pendingResolve = null;
  const shareResponses = [];
  const nextDeferredResponse = () =>
    new Promise((resolve) => {
      pendingResolve = resolve;
    });

  const { byId, machineShareRequests } = await bootDashboardApp([], {
    machines: [
      {
        console_fqdn: 'c123456789ab.alpha.pens.example.test',
        short_name: 'c123456789ab',
        display_name: 'Primary Box',
        device_name: 'primary-box',
        member: 'alice',
        approved: true,
        needs_site_approval: false,
        online: true,
        can_manage: true,
        remove_device_id: 11,
      },
    ],
    machineShareHandler: () => {
      shareResponses.push('called');
      return nextDeferredResponse();
    },
  });

  // Open machine detail via the console-backed server card's Manage shares button.
  const manageBtn = findButton(byId.get('servers-list').children[0], 'Manage shares →');
  assert.ok(manageBtn);
  await manageBtn.dispatch('click');
  await flushMicrotasks();

  const expectedStatus = 'Issuing HTTPS certificate and publishing… (usually 10–20 seconds)';

  // --- 1. Port share modal: error clears busy state, success closes & clears busy state ---
  await byId.get('machine-share-port-btn').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('port-modal').hidden, false);
  assert.equal(byId.get('port-share-status').hidden, true);

  byId.get('port-target-input').value = '8080';
  byId.get('port-site-name').value = 'media';
  byId.get('port-site-note').value = 'Media server';

  const portSubmitPromise1 = byId.get('port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks(8);

  // In-flight assertions: spinner in button, polite status visible, inputs disabled.
  assert.equal(byId.get('port-share-status').hidden, false, 'port share status must be visible while submitting');
  assert.equal(byId.get('port-share-status-text').textContent, expectedStatus);
  assert.equal(byId.get('port-submit-btn').disabled, true);
  assert.equal(byId.get('port-submit-btn').getAttribute('aria-busy'), 'true');
  assert.equal(byId.get('port-submit-btn').querySelectorAll('.spinner').length, 1);
  assert.match(collectText(byId.get('port-submit-btn')), /Sharing…/);
  assert.equal(byId.get('port-target-input').disabled, true);
  assert.equal(byId.get('port-site-name').disabled, true);
  assert.equal(byId.get('port-site-note').disabled, true);
  assert.equal(byId.get('port-cancel-btn').disabled, true);
  assert.equal(byId.get('port-modal-close').disabled, true);

  // Resolve with server error -> spinner & status must clear, inputs re-enabled.
  pendingResolve({
    ok: false,
    status: 502,
    async json() {
      return { error: 'ACME DNS challenge timed out' };
    },
  });
  await portSubmitPromise1;
  await flushMicrotasks();

  assert.equal(byId.get('port-share-error').hidden, false);
  assert.match(byId.get('port-share-error').textContent, /ACME DNS challenge timed out/);
  assert.equal(byId.get('port-share-status').hidden, true);
  assert.equal(byId.get('port-share-status-text').textContent, '');
  assert.equal(byId.get('port-submit-btn').disabled, false);
  assert.equal(byId.get('port-submit-btn').getAttribute('aria-busy'), null);
  assert.equal(byId.get('port-submit-btn').querySelectorAll('.spinner').length, 0);
  assert.equal(byId.get('port-submit-btn').textContent, 'Share');
  assert.equal(byId.get('port-target-input').disabled, false);
  assert.equal(byId.get('port-site-name').disabled, false);
  assert.equal(byId.get('port-site-note').disabled, false);
  assert.equal(byId.get('port-cancel-btn').disabled, false);

  // Retry and succeed -> modal closes and status/spinner clear cleanly.
  const portSubmitPromise2 = byId.get('port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks(8);
  assert.equal(byId.get('port-share-status').hidden, false);
  pendingResolve({
    ok: true,
    status: 200,
    async json() {
      return { ok: true, fqdn: 'media.alpha.pens.example.test' };
    },
  });
  await portSubmitPromise2;
  await flushMicrotasks();
  assert.equal(byId.get('port-modal').hidden, true);
  assert.equal(byId.get('port-share-status').hidden, true);
  assert.equal(byId.get('port-submit-btn').querySelectorAll('.spinner').length, 0);
  assert.equal(byId.get('port-target-input').disabled, false);

  // --- 2. Folder share modal: busy state while submitting, clears on error and success ---
  await byId.get('machine-share-folder-btn').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('folder-modal').hidden, false);
  assert.equal(byId.get('folder-share-status').hidden, true);
  byId.get('folder-site-name').value = 'photos';

  const folderSubmitPromise1 = byId.get('folder-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks(8);

  assert.equal(byId.get('folder-share-status').hidden, false, 'folder share status must be visible while submitting');
  assert.equal(byId.get('folder-share-status-text').textContent, expectedStatus);
  assert.equal(byId.get('folder-submit-btn').disabled, true);
  assert.equal(byId.get('folder-submit-btn').getAttribute('aria-busy'), 'true');
  assert.equal(byId.get('folder-submit-btn').querySelectorAll('.spinner').length, 1);
  assert.equal(byId.get('folder-path-input').disabled, true);
  assert.equal(byId.get('folder-site-name').disabled, true);
  assert.equal(byId.get('folder-site-note').disabled, true);
  assert.equal(byId.get('folder-go-btn').disabled, true);
  assert.equal(byId.get('folder-up-btn').disabled, true);
  assert.equal(byId.get('folder-cancel-btn').disabled, true);
  assert.equal(byId.get('folder-modal-close').disabled, true);

  pendingResolve({
    ok: false,
    status: 500,
    async json() {
      return { error: 'certificate issuance failed' };
    },
  });
  await folderSubmitPromise1;
  await flushMicrotasks();

  assert.equal(byId.get('folder-share-error').hidden, false);
  assert.equal(byId.get('folder-share-status').hidden, true);
  assert.equal(byId.get('folder-submit-btn').disabled, false);
  assert.equal(byId.get('folder-submit-btn').querySelectorAll('.spinner').length, 0);
  assert.equal(byId.get('folder-path-input').disabled, false);
  assert.equal(byId.get('folder-go-btn').disabled, false);
  assert.equal(byId.get('folder-up-btn').disabled, false);

  const folderSubmitPromise2 = byId.get('folder-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks(8);
  assert.equal(byId.get('folder-share-status').hidden, false);
  pendingResolve({
    ok: true,
    status: 200,
    async json() {
      return { ok: true, fqdn: 'photos.alpha.pens.example.test' };
    },
  });
  await folderSubmitPromise2;
  await flushMicrotasks();

  assert.equal(byId.get('folder-modal').hidden, true);
  assert.equal(byId.get('folder-share-status').hidden, true);
  assert.equal(byId.get('folder-submit-btn').querySelectorAll('.spinner').length, 0);
  assert.equal(byId.get('folder-path-input').disabled, false);
  assert.equal(machineShareRequests.length, 4);
  assert.equal(shareResponses.length, 4);
});

test('My Servers view, cross-pen clickable secondary server card, Share into pen selector, URL preview, and cross-pen share/stop work end-to-end', async () => {
  const alphaZone = 'alpha.pens.example.test';
  const betaZone = 'beta.pens.example.test';
  const alphaPubHex = '11'.repeat(32);
  const betaPubHex = '22'.repeat(32);
  const spoofPubHex = '33'.repeat(32);
  const consoleFQDN = `c123456789ab.${alphaZone}`;
  const serverID = `${alphaZone}|${consoleFQDN}`;

  const serverSummary = {
    id: serverID,
    label: 'Studio Mac',
    hostname: 'studio-mac',
    platform: 'darwin/arm64',
    primary_zone: alphaZone,
    primary_short_name: 'alpha',
    console_fqdn: consoleFQDN,
    short_name: 'c123456789ab',
    node_pubkey_hex: alphaPubHex,
    online: true,
    can_manage: true,
    owner_handle: 'alice',
    total_shares: 2,
    pens: [
      {
        zone: alphaZone,
        short_name: 'alpha',
        primary: true,
        node_pubkey_hex: alphaPubHex,
        verified_in_pen: true,
        can_share: true,
        pen_locked: true,
        share_count: 1,
      },
      {
        zone: betaZone,
        short_name: 'beta',
        primary: false,
        node_pubkey_hex: betaPubHex,
        verified_in_pen: true,
        can_share: true,
        pen_locked: true,
        share_count: 1,
      },
    ],
  };

  const {
    byId,
    machineOverviewRequests,
    machineFoldersRequests,
    machineShareRequests,
    machineStopShareRequests,
  } = await bootDashboardApp([], {
    defaultZone: betaZone,
    pens: [
      { zone: alphaZone, short_name: 'alpha', running: true, supports_dashboard: true, pending_count: 0 },
      { zone: betaZone, short_name: 'beta', running: true, supports_dashboard: true, pending_count: 0 },
    ],
    overviewsByZone: {
      [betaZone]: {
        pen: { zone: betaZone, short_name: 'beta', pen_lock_enabled: true },
        me: {
          handle: 'alice',
          role: 'owner',
          is_owner: true,
          is_admin: true,
          can_sign_penlock: true,
          can_sign_sites: true,
          owners: 1,
        },
        pending_approvals: [],
        machines: [
          {
            console_fqdn: '',
            short_name: '',
            display_name: 'Studio Mac',
            device_name: 'studio-mac',
            node_pubkey_hex: betaPubHex,
            member: 'alice',
            approved: true,
            needs_site_approval: false,
            shares_only: true,
            online: true,
            can_manage: true,
            remove_device_id: 77,
          },
          {
            // Same display name, different node_pubkey_hex -> MUST NOT link!
            console_fqdn: '',
            short_name: '',
            display_name: 'Studio Mac',
            device_name: 'studio-mac',
            node_pubkey_hex: spoofPubHex,
            member: 'bob',
            approved: true,
            needs_site_approval: false,
            shares_only: true,
            online: true,
            can_manage: false,
            remove_device_id: null,
          },
        ],
        sites: [],
        devices: [],
        members: [],
      },
    },
    serversPayload: {
      servers: [serverSummary],
      shares_only_links: {
        [`${betaZone}|${betaPubHex}`]: serverID,
      },
    },
    machineOverviewHandler: (payload) => ({
      ok: true,
      status: 200,
      async json() {
        return {
          mode: 'remote',
          hostname: 'studio-mac',
          platform: 'darwin/arm64',
          primary_zone: payload.primary_zone,
          console_fqdn: payload.console_fqdn,
          pens: serverSummary.pens,
          shares: [
            {
              fqdn: `docs.${alphaZone}`,
              name: 'docs',
              zone: alphaZone,
              pen_short: 'alpha',
              target: '/home/alice/Docs',
              folder: true,
            },
            {
              fqdn: `media.${betaZone}`,
              name: 'media',
              zone: betaZone,
              pen_short: 'beta',
              target: '8096',
              folder: false,
            },
          ],
          servers: [],
        };
      },
    }),
  });

  // 1. My Servers badge and view list each owned server once with connected pen pills.
  assert.equal(byId.get('badge-my-servers').hidden, false);
  assert.equal(byId.get('badge-my-servers').textContent, '1');

  await byId.get('nav-my-servers').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('view-my-servers').hidden, false);
  assert.equal(byId.get('view-home').hidden, true);
  const myList = byId.get('my-servers-list');
  assert.equal(myList.children.length, 1);
  const myCardText = collectText(myList.children[0]);
  assert.match(myCardText, /Studio Mac/);
  assert.match(myCardText, /alpha/);
  assert.match(myCardText, /beta/);
  assert.match(myCardText, /2 active shares/);

  // 2. On secondary pen (beta), linked shares-only server card is clickable with "Managed via alpha"
  //    while spoofed same-name card stays non-clickable with "Run by bob".
  const betaServersList = byId.get('servers-list');
  assert.equal(betaServersList.children.length, 2);
  const linkedCard = betaServersList.children[0];
  assert.equal(linkedCard.classList.contains('row-card-clickable'), true, 'linked secondary server card must be clickable');
  const linkedText = collectText(linkedCard);
  assert.match(linkedText, /Managed via alpha/);
  assert.doesNotMatch(linkedText, /Shares only/);
  assert.doesNotMatch(linkedText, /hogman share/);
  assert.ok(findButton(linkedCard, 'Manage shares →'));
  assert.ok(findButton(linkedCard, 'Remove'), 'secondary server card keeps Remove button in Servers view');

  const spoofCard = betaServersList.children[1];
  assert.equal(spoofCard.classList.contains('row-card-clickable'), false, 'same-name spoofed server MUST NOT link');
  const spoofText = collectText(spoofCard);
  assert.match(spoofText, /Run by bob/);
  assert.doesNotMatch(spoofText, /Managed via/);
  assert.equal(findButton(spoofCard, 'Manage shares →'), null);

  // 3. Clicking the linked secondary card from beta opens unified detail view via primary_zone=alpha
  //    with beta pre-selected as the default target pen!
  await findButton(linkedCard, 'Manage shares →').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('machine-detail-view').hidden, false);
  assert.equal(machineOverviewRequests.length, 1);
  assert.deepEqual(machineOverviewRequests[0], {
    primary_zone: alphaZone,
    console_fqdn: consoleFQDN,
    all: false,
  });

  // Connected pen badges shown in server header.
  const detailPensText = collectText(byId.get('machine-detail-pens'));
  assert.match(detailPensText, /alpha/);
  assert.match(detailPensText, /beta/);

  // ALL active shares across BOTH alpha and beta are rendered with pen pills.
  const shareCards = byId.get('machine-shares-list').children;
  assert.equal(shareCards.length, 2, 'must show shares across all connected pens');
  assert.match(collectText(shareCards[0]), /docs/);
  assert.match(collectText(shareCards[0]), /alpha/);
  assert.match(collectText(shareCards[1]), /media/);
  assert.match(collectText(shareCards[1]), /beta/);

  // 4. Port share modal: pre-selected to beta, updates URL preview dynamically, submits cross-pen payload!
  await byId.get('machine-share-port-btn').dispatch('click');
  await flushMicrotasks();
  assert.equal(byId.get('share-port-pen-field').hidden, false, 'Share into pen selector must be visible when >1 shareable pen');
  assert.equal(byId.get('share-port-pen').value, betaZone, 'must pre-select active secondary pen (beta)');
  byId.get('port-target-input').value = '3000';
  byId.get('port-site-name').value = 'wiki';
  await byId.get('port-site-name').dispatch('input');
  assert.equal(byId.get('port-url-preview').textContent, `Will be available at https://wiki.${betaZone}`);

  // Switching selector to alpha updates URL preview dynamically, then switch back to beta.
  byId.get('share-port-pen').value = alphaZone;
  await byId.get('share-port-pen').dispatch('change');
  assert.equal(byId.get('port-url-preview').textContent, `Will be available at https://wiki.${alphaZone}`);
  byId.get('share-port-pen').value = betaZone;
  await byId.get('share-port-pen').dispatch('change');
  assert.equal(byId.get('port-url-preview').textContent, `Will be available at https://wiki.${betaZone}`);

  await byId.get('port-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(machineShareRequests.length, 1);
  assert.equal(machineShareRequests[0].primary_zone, alphaZone);
  assert.equal(machineShareRequests[0].console_fqdn, consoleFQDN);
  assert.equal(machineShareRequests[0].target_zone, betaZone);
  assert.equal(machineShareRequests[0].target_node_pubkey_hex, betaPubHex);
  assert.equal(machineShareRequests[0].kind, 'port');
  assert.equal(machineShareRequests[0].name, 'wiki');
  assert.equal(machineShareRequests[0].target, '3000');

  // 5. Folder share modal: browses via primary_zone=alpha, pre-selects beta, updates URL preview, submits cross-pen folder share!
  await byId.get('machine-share-folder-btn').dispatch('click');
  await flushMicrotasks();
  assert.equal(machineFoldersRequests.length, 1);
  assert.equal(machineFoldersRequests[0].primary_zone, alphaZone);
  assert.equal(byId.get('share-folder-pen-field').hidden, false);
  assert.equal(byId.get('share-folder-pen').value, betaZone);
  assert.equal(byId.get('folder-url-preview').textContent, `Will be available at https://photos.${betaZone}`);

  byId.get('share-folder-pen').value = alphaZone;
  await byId.get('share-folder-pen').dispatch('change');
  assert.equal(byId.get('folder-url-preview').textContent, `Will be available at https://photos.${alphaZone}`);
  byId.get('share-folder-pen').value = betaZone;
  await byId.get('share-folder-pen').dispatch('change');

  await byId.get('folder-share-form').dispatch('submit', { preventDefault() {} });
  await flushMicrotasks();
  assert.equal(machineShareRequests.length, 2);
  assert.equal(machineShareRequests[1].primary_zone, alphaZone);
  assert.equal(machineShareRequests[1].target_zone, betaZone);
  assert.equal(machineShareRequests[1].target_node_pubkey_hex, betaPubHex);
  assert.equal(machineShareRequests[1].kind, 'folder');
  assert.equal(machineShareRequests[1].name, 'photos');

  // 6. Stopping a secondary pen share sends target_zone=beta + target_node_pubkey_hex=betaPubHex!
  const betaShareCard = byId.get('machine-shares-list').children[1];
  const stopBtn = findButton(betaShareCard, 'Stop sharing');
  assert.ok(stopBtn, 'expected Stop sharing button on beta share');
  await stopBtn.dispatch('click');
  assert.equal(stopBtn.textContent, 'Click again to stop');
  await stopBtn.dispatch('click');
  await flushMicrotasks();
  assert.equal(machineStopShareRequests.length, 1);
  assert.deepEqual(machineStopShareRequests[0], {
    primary_zone: alphaZone,
    console_fqdn: consoleFQDN,
    target_zone: betaZone,
    target_node_pubkey_hex: betaPubHex,
    fqdn: `media.${betaZone}`,
    name: 'media',
  });
});
