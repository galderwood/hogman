import assert from "node:assert/strict";
import test from "node:test";

import { STORAGE_KEYS } from "../src/shared/constants.js";
import { createPopupController } from "../src/shared/popup.js";

class FakeElement {
  constructor(tag, id = "") {
    this.tag = tag;
    this.id = id;
    this.type = "";
    this.dataset = {};
    this.disabled = false;
    this.checked = false;
    this.hidden = false;
    this.title = "";
    this.className = "";
    this.children = [];
    this.attrs = {};
    this._text = "";
    this.onclick = null;
    this.onchange = null;
  }

  get textContent() {
    return this._text;
  }

  set textContent(val) {
    this._text = String(val);
    if (this._text === "") {
      this.children = [];
    }
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  setAttribute(name, value) {
    this.attrs[name] = value;
  }

  removeAttribute(name) {
    delete this.attrs[name];
    if (name === "href" || name === "target" || name === "rel") {
      delete this[name];
    }
  }
}

function collectMatching(el, pred, out = []) {
  if (pred(el)) out.push(el);
  for (const child of el.children) collectMatching(child, pred, out);
  return out;
}

function makeFakePopupDOM() {
  const byId = {};
  for (const id of [
    "banner",
    "perm-row",
    "perm-btn",
    "paused-row",
    "override-row",
    "override-text",
    "override-btn",
    "override-active-row",
    "override-active-text",
    "restore-os-proxy-btn",
    "incognito-row",
    "pause",
    "refresh",
    "open-dashboard",
    "dashboard-opt-in-row",
    "allow-dashboard-toggle",
    "pen-list",
    "empty",
  ]) {
    byId[id] = new FakeElement(id === "allow-dashboard-toggle" ? "input" : "div", id);
    if (id === "allow-dashboard-toggle") byId[id].type = "checkbox";
  }
  const doc = {
    getElementById(id) {
      const el = byId[id];
      if (!el) throw new Error(`unexpected getElementById(${id})`);
      return el;
    },
    createElement(tag) {
      return new FakeElement(tag);
    },
    querySelectorAll(selector) {
      const out = [];
      if (selector.includes("#pen-list input[type=checkbox]")) {
        collectMatching(byId["pen-list"], (e) => e.tag === "input" && e.type === "checkbox", out);
      }
      for (const id of [
        "allow-dashboard-toggle",
        "refresh",
        "pause",
        "override-btn",
        "restore-os-proxy-btn",
        "perm-btn",
      ]) {
        if (selector.includes(`#${id}`)) out.push(byId[id]);
      }
      return out;
    },
  };
  return { doc, byId };
}

test("toggling a valid pen keeps squatted pen checkboxes disabled after re-render", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const storage = { [STORAGE_KEYS.enabledZones]: {} };

  const api = {
    runtime: {
      async sendMessage() {
        const enabled = storage[STORAGE_KEYS.enabledZones] || {};
        return {
          state: {
            browser: "chrome",
            paused: false,
            nativeError: "",
            proxyError: "",
            conflict: "",
            conflictDetail: "",
            incognitoAllowed: true,
            missingHostPermission: false,
            entries: [
              {
                zone: "good.pens.hogman.network",
                port: 18000,
                allowedByProfile: Boolean(enabled["good.pens.hogman.network"]),
                squatted: false,
                routeStatus: enabled["good.pens.hogman.network"] ? "active" : "disabled",
              },
              {
                zone: "squat.pens.hogman.network",
                port: 0,
                allowedByProfile: false,
                squatted: true,
                routeStatus: "squatted",
              },
            ],
          },
        };
      },
    },
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const k of keys) out[k] = storage[k];
          return out;
        },
        async set(obj) {
          Object.assign(storage, obj);
        },
      },
    },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  let boxes = doc.querySelectorAll("#pen-list input[type=checkbox]");
  assert.equal(boxes.length, 2);
  assert.equal(boxes[0].disabled, false);
  assert.equal(boxes[1].disabled, true);

  // Enable the valid pen: triggers storageSet + load() -> render() inside try,
  // followed by setControlsDisabled(false) in finally.
  boxes[0].checked = true;
  await boxes[0].onchange();

  boxes = doc.querySelectorAll("#pen-list input[type=checkbox]");
  assert.equal(storage[STORAGE_KEYS.enabledZones]["good.pens.hogman.network"], true);
  assert.equal(boxes[0].checked, true);
  assert.equal(boxes[0].disabled, false);
  assert.equal(boxes[1].disabled, true, "squatted checkbox must stay disabled after toggle re-render");
  assert.equal(byId.refresh.disabled, false);
  assert.equal(byId.pause.disabled, false);
});

test("IPC failure renders error banner instead of blank popup", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const api = {
    runtime: {
      async sendMessage() {
        throw new Error("worker unavailable");
      },
    },
    storage: {
      local: {
        async get() { return {}; },
        async set() {},
      },
    },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  assert.equal(byId.banner.hidden, false);
  assert.match(byId.banner.textContent, /background worker/i);
  assert.equal(byId.empty.hidden, true);
});

test("only active, unpaused, valid pens render clickable home links", async () => {
  const { doc, byId } = makeFakePopupDOM();
  let paused = false;
  const entries = [
    {
      zone: "good.pens.hogman.network",
      port: 18000,
      allowedByProfile: true,
      squatted: false,
      routeStatus: "active",
    },
    {
      zone: "off.pens.hogman.network",
      port: 18001,
      allowedByProfile: false,
      squatted: false,
      routeStatus: "disabled",
    },
    {
      zone: "down.pens.hogman.network",
      port: 0,
      allowedByProfile: true,
      squatted: false,
      routeStatus: "offline",
    },
    {
      zone: "squat.pens.hogman.network",
      port: 0,
      allowedByProfile: true,
      squatted: true,
      routeStatus: "squatted",
    },
    {
      zone: "evil.example.com",
      port: 18002,
      allowedByProfile: true,
      squatted: false,
      routeStatus: "active",
    },
  ];
  const api = {
    runtime: {
      async sendMessage() {
        return {
          state: {
            browser: "chrome",
            paused,
            nativeError: "",
            proxyError: "",
            conflict: "",
            conflictDetail: "",
            incognitoAllowed: true,
            missingHostPermission: false,
            entries,
          },
        };
      },
    },
    storage: { local: { async get() { return {}; }, async set() {} } },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  const links = collectMatching(byId["pen-list"], (e) => e.tag === "a");
  assert.equal(links.length, 1, "only active valid pen should render a link");
  assert.equal(links[0].href, "https://home.good.pens.hogman.network");
  assert.equal(links[0].target, "_blank");
  assert.equal(links[0].rel, "noopener noreferrer");
  assert.equal(links[0].textContent, "good.pens.hogman.network");

  // When paused, no pen should render a clickable link.
  paused = true;
  await ctrl.load();
  const pausedLinks = collectMatching(byId["pen-list"], (e) => e.tag === "a");
  assert.equal(pausedLinks.length, 0, "paused extension must not render active pen links");
});

test("deleted pens render red deleted pill, leave hint, disabled checkbox, and never a clickable link", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const api = {
    runtime: {
      async sendMessage() {
        return {
          state: {
            browser: "chrome",
            paused: false,
            nativeError: "",
            proxyError: "",
            conflict: "",
            conflictDetail: "",
            incognitoAllowed: true,
            missingHostPermission: false,
            entries: [
              {
                zone: "gone.pens.hogman.network",
                port: 0,
                allowedByProfile: true,
                squatted: false,
                deleted: true,
                routeStatus: "deleted",
              },
            ],
          },
        };
      },
    },
    storage: { local: { async get() { return {}; }, async set() {} } },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  const links = collectMatching(byId["pen-list"], (e) => e.tag === "a");
  assert.equal(links.length, 0, "deleted pen must never render clickable home link");

  const pills = collectMatching(byId["pen-list"], (e) => e.className.includes("pill"));
  assert.equal(pills.length, 1);
  assert.equal(pills[0].className, "pill deleted");
  assert.equal(pills[0].textContent, "deleted");

  const spans = collectMatching(byId["pen-list"], (e) => e.tag === "span");
  assert.ok(
    spans.some((s) => s.textContent === "run ~/hogman leave gone.pens.hogman.network"),
    "expected leave hint for deleted pen",
  );

  const checkboxes = collectMatching(byId["pen-list"], (e) => e.tag === "input" && e.type === "checkbox");
  assert.equal(checkboxes.length, 1);
  assert.equal(checkboxes[0].disabled, true);
  assert.equal(checkboxes[0].checked, false);
});

test("OS proxy override shows Restore OS proxy banner and clears allowOSProxyOverride when clicked", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const storage = { [STORAGE_KEYS.allowOSProxyOverride]: false };

  const api = {
    runtime: {
      async sendMessage() {
        const overriding = Boolean(storage[STORAGE_KEYS.allowOSProxyOverride]);
        return {
          state: {
            browser: "chrome",
            paused: false,
            nativeError: "",
            proxyError: "",
            conflict: overriding ? "" : "os_proxy",
            conflictDetail: overriding ? "" : "Corporate PAC",
            osProxyConflict: true,
            osProxyKind: "Corporate PAC",
            allowOSProxyOverride: overriding,
            incognitoAllowed: true,
            missingHostPermission: false,
            entries: [],
          },
        };
      },
    },
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const k of keys) out[k] = storage[k];
          return out;
        },
        async set(obj) {
          Object.assign(storage, obj);
        },
      },
    },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();
  assert.equal(byId["override-row"].hidden, false);
  assert.equal(byId["override-active-row"].hidden, true);

  await byId["override-btn"].onclick();
  assert.equal(storage[STORAGE_KEYS.allowOSProxyOverride], true);
  assert.equal(byId["override-row"].hidden, true);
  assert.equal(byId["override-active-row"].hidden, false);
  assert.match(byId["override-active-text"].textContent, /Corporate PAC/);

  await byId["restore-os-proxy-btn"].onclick();
  assert.equal(storage[STORAGE_KEYS.allowOSProxyOverride], false);
  assert.equal(byId["override-row"].hidden, false);
  assert.equal(byId["override-active-row"].hidden, true);
});

test("setControlsDisabled cleans up prevDisabled on pre-disabled controls and live state_updated updates popup", async () => {
  const { doc, byId } = makeFakePopupDOM();
  let onMsg = null;
  let disableObservedDuringPause = false;
  const api = {
    runtime: {
      async sendMessage() {
        return {
          state: {
            browser: "chrome",
            paused: false,
            nativeError: "",
            proxyError: "",
            conflict: "",
            conflictDetail: "",
            incognitoAllowed: true,
            missingHostPermission: false,
            entries: [],
          },
        };
      },
      onMessage: {
        addListener(fn) {
          onMsg = fn;
        },
      },
    },
    storage: {
      local: {
        async get() { return {}; },
        async set() {
          disableObservedDuringPause = byId.pause.disabled && byId.refresh.disabled;
        },
      },
    },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  byId["perm-btn"].disabled = true;
  ctrl.setControlsDisabled(true);
  assert.equal(byId["perm-btn"].dataset.prevDisabled, "1");
  ctrl.setControlsDisabled(false);
  assert.equal(byId["perm-btn"].disabled, true);
  assert.equal(byId["perm-btn"].dataset.prevDisabled, undefined, "prevDisabled must be deleted even for pre-disabled controls");

  await byId.pause.onclick();
  assert.equal(disableObservedDuringPause, true, "controls must be disabled during async pause click");
  assert.equal(byId.pause.disabled, false);

  // Background push updates open popup without manual refresh.
  assert.equal(typeof onMsg, "function");
  onMsg({
    type: "state_updated",
    state: {
      browser: "chrome",
      paused: false,
      nativeError: "",
      proxyError: "",
      conflict: "",
      conflictDetail: "",
      incognitoAllowed: true,
      missingHostPermission: false,
      entries: [
        {
          zone: "pushed.pens.hogman.network",
          port: 18055,
          allowedByProfile: true,
          squatted: false,
          routeStatus: "active",
        },
      ],
    },
  });
  const links = collectMatching(byId["pen-list"], (e) => e.tag === "a");
  assert.equal(links.length, 1);
  assert.equal(links[0].textContent, "pushed.pens.hogman.network");
});

test("Open Dashboard button requires per-profile enablement (enabled pen or explicit opt-in) and disables safely otherwise", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const storage = {};
  let stateObj = {
    browser: "chrome",
    paused: false,
    nativeError: "",
    proxyError: "",
    conflict: "",
    conflictDetail: "",
    incognitoAllowed: true,
    missingHostPermission: false,
    allowDashboard: false,
    dashboardAllowed: false,
    adminHost: "admin-k7m3x5p2q4w6.pens.hogman.network",
    adminPort: 18500,
    entries: [],
  };
  const api = {
    runtime: {
      async sendMessage() {
        const allowDashboard = Boolean(storage[STORAGE_KEYS.allowDashboard]);
        return {
          state: {
            ...stateObj,
            allowDashboard,
            dashboardAllowed: Boolean(stateObj.dashboardAllowed) || allowDashboard,
          },
        };
      },
    },
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const k of keys) out[k] = storage[k];
          return out;
        },
        async set(obj) {
          Object.assign(storage, obj);
        },
      },
    },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  // Zero-pen profile with allowDashboard=false -> button disabled, opt-in toggle shown!
  const dash = byId["open-dashboard"];
  const optInRow = byId["dashboard-opt-in-row"];
  const allowToggle = byId["allow-dashboard-toggle"];
  assert.equal(dash.href, undefined);
  assert.equal(dash.className, "dashboard-btn is-disabled");
  assert.equal(dash.attrs["aria-disabled"], "true");
  assert.equal(dash.attrs.tabindex, "-1");
  assert.match(dash.title, /enable a pen|dashboard in this profile/i);
  assert.equal(optInRow.hidden, false);
  assert.equal(allowToggle.checked, false);

  // Toggling "Enable dashboard in this profile" persists allowDashboard and enables the button!
  allowToggle.checked = true;
  await allowToggle.onchange();
  assert.equal(storage[STORAGE_KEYS.allowDashboard], true);
  assert.equal(dash.href, "https://admin-k7m3x5p2q4w6.pens.hogman.network/");
  assert.equal(dash.target, "_blank");
  assert.equal(dash.rel, "noopener noreferrer");
  assert.equal(dash.className, "dashboard-btn");
  assert.equal(dash.attrs["aria-disabled"], "false");
  assert.equal(dash.attrs.tabindex, undefined);

  // Having an enabled pen hides the zero-pen opt-in row and enables Open Dashboard even with allowDashboard=false.
  storage[STORAGE_KEYS.allowDashboard] = false;
  stateObj = {
    ...stateObj,
    entries: [
      {
        zone: "alpha.pens.hogman.network",
        port: 18500,
        allowedByProfile: true,
        squatted: false,
        deleted: false,
        routeStatus: "active",
      },
    ],
  };
  await ctrl.load();
  assert.equal(optInRow.hidden, true);
  assert.equal(dash.href, "https://admin-k7m3x5p2q4w6.pens.hogman.network/");
  assert.equal(dash.attrs["aria-disabled"], "false");

  // Paused -> disabled with tooltip, href removed.
  stateObj = { ...stateObj, paused: true };
  await ctrl.load();
  assert.equal(dash.href, undefined);
  assert.equal(dash.className, "dashboard-btn is-disabled");
  assert.equal(dash.attrs["aria-disabled"], "true");
  assert.equal(dash.attrs.tabindex, "-1");
  assert.match(dash.title, /resume/i);

  // No running agent (adminPort: 0) -> disabled.
  stateObj = { ...stateObj, paused: false, adminPort: 0 };
  await ctrl.load();
  assert.equal(dash.href, undefined);
  assert.equal(dash.attrs["aria-disabled"], "true");
  assert.match(dash.title, /start a pen agent/i);

  // Invalid / non-admin host -> disabled (never links to arbitrary host).
  stateObj = { ...stateObj, adminHost: "evil.example.com", adminPort: 18500 };
  await ctrl.load();
  assert.equal(dash.href, undefined);
  assert.equal(dash.attrs["aria-disabled"], "true");

  // Proxy conflict -> disabled.
  stateObj = {
    ...stateObj,
    adminHost: "admin-k7m3x5p2q4w6.pens.hogman.network",
    adminPort: 18500,
    conflict: "os_proxy",
  };
  await ctrl.load();
  assert.equal(dash.href, undefined);
  assert.equal(dash.attrs["aria-disabled"], "true");
  assert.match(dash.title, /conflict/i);

  // Firefox missing host permission -> disabled.
  stateObj = {
    ...stateObj,
    browser: "firefox",
    conflict: "",
    missingHostPermission: true,
  };
  await ctrl.load();
  assert.equal(dash.href, undefined);
  assert.equal(dash.attrs["aria-disabled"], "true");
  assert.match(dash.title, /permission/i);
});

test("popup renders pre-PSL >1-pen warning banner when >= 2 pens are enabled in one profile", async () => {
  const { doc, byId } = makeFakePopupDOM();
  byId["multi-pen-warning"] = new FakeElement("div", "multi-pen-warning");
  byId["multi-pen-warning"].hidden = true;

  let pslListed = false;
  let entries = [
    { zone: "alpha.pens.hogman.network", port: 54321, allowedByProfile: true, routeStatus: "active" },
    { zone: "beta.pens.hogman.network", port: 54322, allowedByProfile: false, routeStatus: "disabled" },
  ];
  const api = {
    runtime: {
      async sendMessage() {
        return {
          state: {
            browser: "chrome",
            paused: false,
            nativeError: "",
            proxyError: "",
            conflict: "",
            conflictDetail: "",
            incognitoAllowed: true,
            missingHostPermission: false,
            pslListed,
            entries,
          },
        };
      },
    },
    storage: { local: { async get() { return {}; }, async set() {} } },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();
  assert.equal(byId["multi-pen-warning"].hidden, true, "1 enabled pen should not show warning");

  entries[1].allowedByProfile = true;
  entries[1].routeStatus = "active";
  await ctrl.load();
  assert.equal(byId["multi-pen-warning"].hidden, false, "2 enabled pens pre-PSL must show warning");

  pslListed = true;
  await ctrl.load();
  assert.equal(byId["multi-pen-warning"].hidden, true, "PSL-listed apex clears multi-pen warning");
});

test("quarantined pens do not enable dashboard or clickable links, and V2 pens omit V1 home.* links", async () => {
  const { doc, byId } = makeFakePopupDOM();
  let entries = [
    {
      zone: "quar.pens.hogman.network",
      pen: "quar",
      v2: true,
      port: 0,
      allowedByProfile: true,
      squatted: false,
      deleted: false,
      quarantined: true,
      routeStatus: "quarantined",
    },
  ];
  const api = {
    runtime: {
      async sendMessage() {
        return {
          state: {
            browser: "chrome",
            paused: false,
            nativeError: "",
            proxyError: "",
            conflict: "",
            conflictDetail: "",
            incognitoAllowed: true,
            missingHostPermission: false,
            allowDashboard: false,
            dashboardAllowed: false,
            adminHost: "admin-k7m3x5p2q4w6.pens.hogman.network",
            adminPort: 18500,
            entries,
          },
        };
      },
    },
    storage: { local: { async get() { return {}; }, async set() {} } },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  // Quarantined pen must NOT count as an enabled pen for dashboard gating or opt-in row hiding.
  assert.equal(byId["open-dashboard"].href, undefined);
  assert.equal(byId["open-dashboard"].attrs["aria-disabled"], "true");
  assert.equal(byId["dashboard-opt-in-row"].hidden, false);

  // Quarantined pen renders pill, recovery hint, disabled unchecked checkbox, and zero links.
  assert.equal(collectMatching(byId["pen-list"], (e) => e.tag === "a").length, 0);
  const pills = collectMatching(byId["pen-list"], (e) => e.className.includes("pill"));
  assert.equal(pills.length, 1);
  assert.equal(pills[0].className, "pill quarantined");
  assert.equal(pills[0].textContent, "quarantined");
  const spans = collectMatching(byId["pen-list"], (e) => e.tag === "span");
  assert.ok(spans.some((s) => s.textContent === "quarantined (run hogman recover)"));
  const boxes = collectMatching(byId["pen-list"], (e) => e.tag === "input" && e.type === "checkbox");
  assert.equal(boxes.length, 1);
  assert.equal(boxes[0].disabled, true);
  assert.equal(boxes[0].checked, false);

  // Active V2 pen (including digit-leading `42farm`) must NOT generate a V1 `https://home.<zone>` link.
  entries = [
    {
      zone: "42farm.pens.hogman.network",
      pen: "42farm",
      v2: true,
      port: 54321,
      allowedByProfile: true,
      squatted: false,
      deleted: false,
      quarantined: false,
      routeStatus: "active",
    },
    {
      zone: "myfarm.pens.hogman.network",
      pen: "myfarm",
      v2: true,
      port: 54322,
      allowedByProfile: true,
      squatted: false,
      deleted: false,
      quarantined: false,
      routeStatus: "active",
    },
  ];
  await ctrl.load();
  const v2Links = collectMatching(byId["pen-list"], (e) => e.tag === "a");
  assert.equal(v2Links.length, 0, "V2 pens must never generate legacy https://home.<zone> links");
});
