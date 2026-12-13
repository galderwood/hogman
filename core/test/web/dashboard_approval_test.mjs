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

async function bootDashboardApp(pendingApprovals) {
  const zone = 'alpha.pens.example.test';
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
  const fetchMock = async (reqPath, opts = {}) => {
    const method = (opts.method || 'GET').toUpperCase();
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
            pens: [
              {
                zone,
                short_name: 'alpha',
                running: true,
                supports_dashboard: true,
                pending_count: pendingApprovals.length,
              },
            ],
          };
        },
      };
    }
    if (method === 'GET' && reqPath === `/api/pens/${encodeURIComponent(zone)}/overview`) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            pen: {
              zone,
              pen_lock_enabled: true,
              gate_origin: 'https://alpha.gate.example.test',
            },
            me: {
              handle: 'alice',
              role: 'owner',
              is_owner: true,
              is_admin: true,
              can_sign_penlock: true,
              owners: 1,
            },
            pending_approvals: pendingApprovals,
            machines: [],
            sites: [],
            devices: [],
            members: [],
          };
        },
      };
    }
    if (method === 'POST' && reqPath === `/api/pens/${encodeURIComponent(zone)}/approve-machine`) {
      const payload = JSON.parse(opts.body);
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

  return { byId, approveRequests };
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
