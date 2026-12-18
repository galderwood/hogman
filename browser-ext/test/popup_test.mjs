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
    "multi-pen-warning",
    "pause",
    "refresh",
    "pen-list",
    "empty",
  ]) {
    byId[id] = new FakeElement("div", id);
  }
  byId["multi-pen-warning"].hidden = true;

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
                pen: "good",
                zone: "good.p.hogpen.network",
                port: 54321,
                allowedByProfile: Boolean(enabled["good.p.hogpen.network"]),
                squatted: false,
                routeStatus: enabled["good.p.hogpen.network"] ? "active" : "disabled",
              },
              {
                pen: "squat",
                zone: "squat.p.hogpen.network",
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
  assert.equal(storage[STORAGE_KEYS.enabledZones]["good.p.hogpen.network"], true);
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

test("V2 pens render plain zone text without legacy https://home.<zone> links", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const entries = [
    {
      pen: "42farm",
      zone: "42farm.p.hogpen.network",
      port: 54321,
      allowedByProfile: true,
      squatted: false,
      deleted: false,
      quarantined: false,
      routeStatus: "active",
    },
    {
      pen: "myfarm",
      zone: "myfarm.p.hogpen.network",
      port: 54322,
      allowedByProfile: true,
      squatted: false,
      deleted: false,
      quarantined: false,
      routeStatus: "active",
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
  assert.equal(links.length, 0, "V2 pens must never generate legacy https://home.<zone> links");

  const zones = collectMatching(byId["pen-list"], (e) => e.className === "pen-zone");
  assert.deepEqual(
    zones.map((z) => z.textContent),
    ["42farm.p.hogpen.network", "myfarm.p.hogpen.network"],
  );
});

test("deleted and quarantined pens render red pills, recovery/leave hints, disabled unchecked checkboxes, and zero links", async () => {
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
                pen: "gone",
                zone: "gone.p.hogpen.network",
                port: 0,
                allowedByProfile: true,
                squatted: false,
                deleted: true,
                quarantined: false,
                routeStatus: "deleted",
              },
              {
                pen: "quar",
                zone: "quar.p.hogpen.network",
                port: 0,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: true,
                routeStatus: "quarantined",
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

  assert.equal(collectMatching(byId["pen-list"], (e) => e.tag === "a").length, 0);

  const pills = collectMatching(byId["pen-list"], (e) => e.className.includes("pill"));
  assert.deepEqual(
    pills.map((p) => [p.className, p.textContent]),
    [
      ["pill deleted", "deleted"],
      ["pill quarantined", "quarantined"],
    ],
  );

  const spans = collectMatching(byId["pen-list"], (e) => e.tag === "span");
  assert.ok(
    spans.some((s) => s.textContent === "run hogman leave gone"),
    "expected V2 leave hint for deleted pen",
  );
  assert.ok(
    spans.some((s) => s.textContent === "quarantined (run hogman recover)"),
    "expected recovery hint for quarantined pen",
  );

  const checkboxes = collectMatching(byId["pen-list"], (e) => e.tag === "input" && e.type === "checkbox");
  assert.equal(checkboxes.length, 2);
  for (const box of checkboxes) {
    assert.equal(box.disabled, true);
    assert.equal(box.checked, false);
  }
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
          pen: "pushed",
          zone: "pushed.p.hogpen.network",
          port: 54355,
          allowedByProfile: true,
          squatted: false,
          routeStatus: "active",
        },
      ],
    },
  });
  const zones = collectMatching(byId["pen-list"], (e) => e.className === "pen-zone");
  assert.equal(zones.length, 1);
  assert.equal(zones[0].textContent, "pushed.p.hogpen.network");
});

test("popup renders pre-PSL >1-pen warning banner when >= 2 pens are enabled in one profile", async () => {
  const { doc, byId } = makeFakePopupDOM();

  let pslListed = false;
  let entries = [
    { pen: "alpha", zone: "alpha.p.hogpen.network", port: 54321, allowedByProfile: true, routeStatus: "active" },
    { pen: "beta", zone: "beta.p.hogpen.network", port: 54322, allowedByProfile: false, routeStatus: "disabled" },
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
