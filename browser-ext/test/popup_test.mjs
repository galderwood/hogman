import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { STORAGE_KEYS } from "../src/shared/constants.js";
import { computeEffectiveRoutes, maybeAutoEnableSolePen, sanitizeNativeSnapshot } from "../src/shared/pac.js";
import { createPopupController } from "../src/shared/popup.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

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
    "exit-offline-row",
    "exit-offline-text",
    "exit-turn-off-btn",
    "exit-unenforceable-row",
    "exit-unenforceable-text",
    "exit-unenforceable-off-btn",
    "exit-perm-row",
    "exit-perm-btn",
    "exit-perm-off-btn",
    "exit-error-row",
    "exit-section",
    "exit-status-pill",
    "exit-list",
    "exit-trust-note",
    "exit-scope-note",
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
    "all-shares-link",
    "pause",
    "refresh",
    "pen-list",
    "empty",
  ]) {
    byId[id] = new FakeElement("div", id);
  }
  byId["multi-pen-warning"].hidden = true;
  byId["all-shares-link"].hidden = true;
  byId["exit-section"].hidden = true;
  byId["exit-offline-row"].hidden = true;
  byId["exit-unenforceable-row"].hidden = true;
  byId["exit-perm-row"].hidden = true;
  byId["exit-error-row"].hidden = true;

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
      if (selector.includes("#exit-list button")) {
        collectMatching(byId["exit-list"], (e) => e.tag === "button", out);
      }
      for (const id of [
        "refresh",
        "pause",
        "override-btn",
        "restore-os-proxy-btn",
        "perm-btn",
        "exit-turn-off-btn",
        "exit-unenforceable-off-btn",
        "exit-perm-btn",
        "exit-perm-off-btn",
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
  const sentMessages = [];
  const popupStorageWrites = [];

  const api = {
    runtime: {
      async sendMessage(msg) {
        sentMessages.push(msg);
        if (msg && msg.type === "setZoneEnabled") {
          const next = { ...(storage[STORAGE_KEYS.enabledZones] || {}) };
          if (msg.enabled) next[msg.zone] = true;
          else delete next[msg.zone];
          storage[STORAGE_KEYS.enabledZones] = next;
        }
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
          popupStorageWrites.push(obj);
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

  // Enable the valid pen: routes through background setZoneEnabled message instead of
  // writing storage.local directly from the popup.
  boxes[0].checked = true;
  await boxes[0].onchange();

  boxes = doc.querySelectorAll("#pen-list input[type=checkbox]");
  assert.deepEqual(sentMessages.at(-1), {
    type: "setZoneEnabled",
    zone: "good.p.hogpen.network",
    enabled: true,
  });
  assert.equal(
    popupStorageWrites.length,
    0,
    "popup checkbox toggle must serialize via background message rather than direct storage.local.set",
  );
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

test("V2 active pens link to extension-local home.html#pen=<pen> without legacy https://home.<zone> links", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const entries = [
    {
      pen: "42farm",
      zone: "42farm.p.hogpen.network",
      port: 54321,
      up: true,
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
      up: true,
      allowedByProfile: true,
      squatted: false,
      deleted: false,
      quarantined: false,
      routeStatus: "active",
    },
    {
      pen: "offpen",
      zone: "offpen.p.hogpen.network",
      port: 54323,
      up: true,
      allowedByProfile: false,
      squatted: false,
      deleted: false,
      quarantined: false,
      routeStatus: "disabled",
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
  assert.equal(
    links.some((a) => String(a.href || "").includes("https://home.")),
    false,
    "V2 pens must never generate legacy https://home.<zone> links",
  );
  assert.deepEqual(
    links.map((a) => [a.className, a.href, a.target, a.rel, a.textContent]),
    [
      ["pen-zone-link", "home.html#pen=42farm", "_blank", "noopener noreferrer", "42farm.p.hogpen.network"],
      ["pen-zone-link", "home.html#pen=myfarm", "_blank", "noopener noreferrer", "myfarm.p.hogpen.network"],
    ],
  );
  assert.equal(byId["all-shares-link"].hidden, false, "All Shares link must show when >=1 pen is active");

  // Disabled pen renders plain text without any link.
  const zones = collectMatching(byId["pen-list"], (e) => e.className === "pen-zone");
  assert.equal(zones.length, 3);
  assert.equal(zones[2].textContent, "offpen.p.hogpen.network");
  assert.equal(collectMatching(zones[2], (e) => e.tag === "a").length, 0);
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
  const zoneLinks = collectMatching(zones[0], (e) => e.className === "pen-zone-link");
  assert.equal(zoneLinks.length, 1);
  assert.equal(zoneLinks[0].textContent, "pushed.p.hogpen.network");
  assert.equal(zoneLinks[0].href, "home.html#pen=pushed");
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

test("enabled active pen renders verified clickable share links with rel and textContent escaping", async () => {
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
                pen: "myfarm",
                apex: "p.hogpen.network",
                zone: "myfarm.p.hogpen.network",
                port: 54321,
                up: true,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "active",
                shares: [
                  {
                    name: "photos",
                    display_name: "Family <script>alert(1)</script> Photos",
                    url: "https://photos--myfarm.p.hogpen.network/",
                  },
                  {
                    name: "docs",
                    display_name: "Docs",
                    url: "https://docs--myfarm.p.hogpen.network/",
                  },
                ],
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

  const links = collectMatching(byId["pen-list"], (e) => e.className === "share-link");
  assert.equal(links.length, 2);

  // Pen name itself links to home.html#pen=myfarm.
  const zoneLinks = collectMatching(byId["pen-list"], (e) => e.className === "pen-zone-link");
  assert.equal(zoneLinks.length, 1);
  assert.equal(zoneLinks[0].href, "home.html#pen=myfarm");
  assert.equal(zoneLinks[0].target, "_blank");
  assert.equal(zoneLinks[0].rel, "noopener noreferrer");

  // First share: root share with HTML chars safely in textContent only (never innerHTML).
  assert.equal(links[0].href, "https://photos--myfarm.p.hogpen.network/");
  assert.equal(links[0].attrs.href, "https://photos--myfarm.p.hogpen.network/");
  assert.equal(links[0].target, "_blank");
  assert.equal(links[0].rel, "noopener noreferrer");
  assert.equal(links[0].attrs.rel, "noopener noreferrer");
  assert.equal("innerHTML" in links[0], false);
  const name0 = collectMatching(links[0], (e) => e.className === "share-name");
  assert.equal(name0.length, 1);
  assert.equal(name0[0].textContent, "Family <script>alert(1)</script> Photos");
  assert.equal("innerHTML" in name0[0], false);

  // Second share: renders clean link and display name.
  assert.equal(links[1].href, "https://docs--myfarm.p.hogpen.network/");
  assert.equal(links[1].target, "_blank");
  assert.equal(links[1].rel, "noopener noreferrer");
  const name1 = collectMatching(links[1], (e) => e.className === "share-name");
  assert.equal(name1[0].textContent, "Docs");
});

test("disabled, down, paused, and quarantined pens hide share links and malicious URLs are never rendered", async () => {
  const { doc, byId } = makeFakePopupDOM();
  let paused = false;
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
            entries: [
              {
                pen: "activepen",
                apex: "p.hogpen.network",
                zone: "activepen.p.hogpen.network",
                port: 54321,
                up: true,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "active",
                shares: [
                  { name: "legit", display_name: "Legit", url: "https://legit--activepen.p.hogpen.network/" },
                  { name: "xss", display_name: "XSS", url: "javascript:alert(1)" },
                  { name: "http", display_name: "HTTP", url: "http://http--activepen.p.hogpen.network/" },
                  { name: "evil", display_name: "Wrong Apex", url: "https://evil--activepen.evil.com/" },
                  { name: "foo", display_name: "Wrong Pen", url: "https://foo--otherpen.p.hogpen.network/" },
                ],
              },
              {
                pen: "disabledpen",
                apex: "p.hogpen.network",
                zone: "disabledpen.p.hogpen.network",
                port: 54322,
                up: true,
                allowedByProfile: false,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "disabled",
                shares: [
                  { name: "app", display_name: "Disabled App", url: "https://app--disabledpen.p.hogpen.network/" },
                ],
              },
              {
                pen: "downpen",
                apex: "p.hogpen.network",
                zone: "downpen.p.hogpen.network",
                port: 0,
                up: false,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "down",
                shares: [
                  { name: "app", display_name: "Down App", url: "https://app--downpen.p.hogpen.network/" },
                ],
              },
              {
                pen: "quarpen",
                apex: "p.hogpen.network",
                zone: "quarpen.p.hogpen.network",
                port: 0,
                up: false,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: true,
                routeStatus: "quarantined",
                shares: [
                  { name: "app", display_name: "Quar App", url: "https://app--quarpen.p.hogpen.network/" },
                ],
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

  // Only the single valid share on `activepen` is rendered; all malicious URLs and all
  // disabled/down/quarantined pen shares are strictly suppressed.
  const shareLinks = collectMatching(byId["pen-list"], (e) => e.className === "share-link");
  assert.deepEqual(
    shareLinks.map((a) => a.href),
    ["https://legit--activepen.p.hogpen.network/"],
  );
  // Only the single active enabled pen gets a clickable pen-zone-link (never disabled/down/quarantined).
  const zoneLinks = collectMatching(byId["pen-list"], (e) => e.className === "pen-zone-link");
  assert.deepEqual(
    zoneLinks.map((a) => a.href),
    ["home.html#pen=activepen"],
  );
  assert.equal(byId["all-shares-link"].hidden, false);

  // When paused, even the active enabled pen hides all clickable links and All Shares.
  paused = true;
  await ctrl.load();
  assert.equal(collectMatching(byId["pen-list"], (e) => e.tag === "a").length, 0);
  assert.equal(byId["all-shares-link"].hidden, true);
});

test("popup caps inline shares at 6 and renders View all N shares link to home.html#pen=<pen>", async () => {
  const { doc, byId } = makeFakePopupDOM();
  const shares = Array.from({ length: 8 }, (_, idx) => ({
    name: `app${idx + 1}`,
    display_name: `App ${idx + 1}`,
    url: `https://app${idx + 1}--myfarm.p.hogpen.network/`,
  }));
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
                pen: "myfarm",
                apex: "p.hogpen.network",
                zone: "myfarm.p.hogpen.network",
                port: 54321,
                up: true,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "active",
                shares,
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

  const inlineLinks = collectMatching(byId["pen-list"], (e) => e.className === "share-link");
  assert.equal(inlineLinks.length, 6, "popup should cap inline shares at 6");
  const moreLinks = collectMatching(byId["pen-list"], (e) => e.className === "share-more-link");
  assert.equal(moreLinks.length, 1);
  assert.equal(moreLinks[0].href, "home.html#pen=myfarm");
  assert.equal(moreLinks[0].target, "_blank");
  assert.equal(moreLinks[0].rel, "noopener noreferrer");
  assert.equal(moreLinks[0].textContent, "View all 8 shares \u2192");
});

test("popup hides EVERY clickable link for every blocking state in linksAllowed(st)", async () => {
  const shares = Array.from({ length: 8 }, (_, idx) => ({
    name: `app${idx + 1}`,
    display_name: `App ${idx + 1}`,
    url: `https://app${idx + 1}--myfarm.p.hogpen.network/`,
  }));
  const activeEntry = {
    pen: "myfarm",
    apex: "p.hogpen.network",
    zone: "myfarm.p.hogpen.network",
    port: 54321,
    up: true,
    allowedByProfile: true,
    squatted: false,
    deleted: false,
    quarantined: false,
    routeStatus: "active",
    shares,
  };
  const baseState = {
    browser: "chrome",
    paused: false,
    nativeError: "",
    proxyError: "",
    conflict: "",
    conflictDetail: "",
    incognitoAllowed: true,
    missingHostPermission: false,
    entries: [activeEntry],
  };

  let current = baseState;
  const { doc, byId } = makeFakePopupDOM();
  const api = {
    runtime: {
      async sendMessage() {
        return { state: current };
      },
    },
    storage: { local: { async get() { return {}; }, async set() {} } },
  };
  const ctrl = createPopupController(doc, api);

  // Baseline healthy state shows All Shares, pen-zone-link, 6 inline share-links, and View all 8 shares.
  await ctrl.load();
  assert.equal(byId["all-shares-link"].hidden, false);
  assert.equal(collectMatching(byId["pen-list"], (e) => e.className === "pen-zone-link").length, 1);
  assert.equal(collectMatching(byId["pen-list"], (e) => e.className === "share-link").length, 6);
  assert.equal(collectMatching(byId["pen-list"], (e) => e.className === "share-more-link").length, 1);

  const blockingCases = [
    ["paused", { ...baseState, paused: true }],
    ["nativeError", { ...baseState, nativeError: "native host disconnected" }],
    ["proxyError", { ...baseState, proxyError: "proxy write failed" }],
    ["conflict:other_extension", { ...baseState, conflict: "other_extension", conflictDetail: "Other VPN controls proxy." }],
    ["conflict:policy", { ...baseState, conflict: "policy", conflictDetail: "Locked by policy." }],
    ["conflict:os_proxy", { ...baseState, conflict: "os_proxy", conflictDetail: "Corporate PAC" }],
    ["missingHostPermission (Firefox)", { ...baseState, browser: "firefox", missingHostPermission: true }],
  ];

  for (const [label, blockedState] of blockingCases) {
    current = blockedState;
    await ctrl.load();
    assert.equal(
      byId["all-shares-link"].hidden,
      true,
      `#all-shares-link must be hidden for ${label}`,
    );
    assert.equal(
      collectMatching(byId["pen-list"], (e) => e.tag === "a").length,
      0,
      `popup must render ZERO <a> links (pen, share, or view-all) for ${label}`,
    );
  }
});

test("popup displays explicit non-clickable notice when shares are omitted or exceed 64 (D-56)", async () => {
  const overCapShares = Array.from({ length: 65 }, (_, i) => ({
    name: `app${String(i).padStart(3, "0")}`,
    display_name: `App ${i}`,
    url: `https://app${String(i).padStart(3, "0")}--overpen.p.hogpen.network/`,
  }));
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
                pen: "bigpen",
                apex: "p.hogpen.network",
                zone: "bigpen.p.hogpen.network",
                port: 54321,
                up: true,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "active",
                shares: [],
                sharesOmitted: true,
                shareCount: 72,
              },
              {
                pen: "overpen",
                apex: "p.hogpen.network",
                zone: "overpen.p.hogpen.network",
                port: 54322,
                up: true,
                allowedByProfile: true,
                squatted: false,
                deleted: false,
                quarantined: false,
                routeStatus: "active",
                shares: overCapShares,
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

  assert.equal(collectMatching(byId["pen-list"], (e) => e.className === "share-link").length, 0);
  assert.equal(collectMatching(byId["pen-list"], (e) => e.className === "share-more-link").length, 0);
  const notices = collectMatching(byId["pen-list"], (e) => e.className === "share-omitted-notice");
  assert.deepEqual(
    notices.map((n) => n.textContent),
    [
      "Too many shares to list (72); run hogman share list.",
      "Too many shares to list (65); run hogman share list.",
    ],
  );
  for (const n of notices) {
    assert.equal(collectMatching(n, (e) => e.tag === "a").length, 0, "omitted notice must be non-clickable");
  }
});

test("unchecking an auto-enabled sole pen persists {} so refreshes never re-enable it, and popup.html copy matches v0.2.2", async () => {
  const popupHtml = fs.readFileSync(path.resolve(__dirname, "../src/shared/popup.html"), "utf8");
  assert.match(
    popupHtml,
    /Your first pen is enabled automatically in a new profile\. Additional pens start blocked until you enable them\./,
  );
  assert.equal(popupHtml.includes("Blocked by default in each browser profile."), false);

  const { doc, byId } = makeFakePopupDOM();
  const storage = {}; // fresh profile: STORAGE_KEYS.enabledZones is undefined
  const rawSnapshot = {
    ok: true,
    version: "2",
    pens: [{ pen: "alpha", apex: "p.hogpen.network", port: 54321, up: true }],
  };

  function computeBackgroundState() {
    const snap = sanitizeNativeSnapshot(rawSnapshot);
    const autoEnable = maybeAutoEnableSolePen(snap.pens, storage[STORAGE_KEYS.enabledZones]);
    if (autoEnable.shouldPersist) {
      storage[STORAGE_KEYS.enabledZones] = autoEnable.enabledZones;
    }
    const { entries } = computeEffectiveRoutes(snap.pens, { enabledZones: autoEnable.enabledZones });
    return {
      browser: "chrome",
      paused: false,
      nativeError: "",
      proxyError: "",
      conflict: "",
      conflictDetail: "",
      incognitoAllowed: true,
      missingHostPermission: false,
      entries,
    };
  }

  const sentMessages = [];
  const popupStorageWrites = [];
  const api = {
    runtime: {
      async sendMessage(msg) {
        sentMessages.push(msg);
        if (msg && msg.type === "setZoneEnabled") {
          const cur = storage[STORAGE_KEYS.enabledZones];
          const next = cur && typeof cur === "object" && !Array.isArray(cur) ? { ...cur } : {};
          if (msg.enabled) next[msg.zone] = true;
          else delete next[msg.zone];
          storage[STORAGE_KEYS.enabledZones] = next;
        }
        return { state: computeBackgroundState() };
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
          popupStorageWrites.push(obj);
          Object.assign(storage, obj);
        },
      },
    },
  };

  const ctrl = createPopupController(doc, api);
  await ctrl.load();

  // First load on fresh profile auto-enables sole pen.
  assert.deepEqual(storage[STORAGE_KEYS.enabledZones], { "alpha.p.hogpen.network": true });
  let boxes = doc.querySelectorAll("#pen-list input[type=checkbox]");
  assert.equal(boxes.length, 1);
  assert.equal(boxes[0].checked, true);

  // User unchecks sole pen -> popup sends setZoneEnabled to background (zero direct storage writes).
  boxes[0].checked = false;
  await boxes[0].onchange();

  assert.deepEqual(sentMessages.at(-1), {
    type: "setZoneEnabled",
    zone: "alpha.p.hogpen.network",
    enabled: false,
  });
  assert.equal(popupStorageWrites.length, 0);
  assert.deepEqual(storage[STORAGE_KEYS.enabledZones], {});
  assert.equal(STORAGE_KEYS.enabledZones in storage, true);
  boxes = doc.querySelectorAll("#pen-list input[type=checkbox]");
  assert.equal(boxes[0].checked, false);

  // Clicking Refresh or reopening popup must keep the pen unchecked and blocked.
  await byId.refresh.onclick();
  await ctrl.load();
  assert.deepEqual(storage[STORAGE_KEYS.enabledZones], {});
  boxes = doc.querySelectorAll("#pen-list input[type=checkbox]");
  assert.equal(boxes[0].checked, false);
});

test("popup hides Browser Exit section when unused, renders safe trust disclosure, kill-switch banner, WebRTC scope note, and Chrome/Firefox permission flows", async () => {
  const { doc, byId } = makeFakePopupDOM();
  let state = {
    browser: "chrome",
    paused: false,
    nativeError: "",
    proxyError: "",
    exitError: "",
    conflict: "",
    conflictDetail: "",
    incognitoAllowed: true,
    missingHostPermission: false,
    missingExitHostPermission: false,
    entries: [],
    exits: [],
    activeExit: null,
    activeExitStatus: "off",
    activeExitEntry: null,
    webrtcProtected: false,
  };
  const sentMessages = [];
  const permRequests = [];
  let permHandler = async () => true;

  const api = {
    runtime: {
      async sendMessage(msg) {
        sentMessages.push(msg);
        if (msg.type === "setActiveExit") {
          state = {
            ...state,
            activeExit: msg.exit,
            activeExitStatus: msg.exit ? "active" : "off",
            activeExitEntry: msg.exit
              ? state.exits.find((e) => e.pen === msg.exit.pen && e.name === msg.exit.name) || null
              : null,
          };
        }
        return { state };
      },
    },
    permissions: {
      async request(req) {
        permRequests.push(req);
        return permHandler(req);
      },
      async contains() {
        return false;
      },
    },
    storage: { local: { async get() { return {}; }, async set() {} } },
  };

  const ctrl = createPopupController(doc, api);

  // 1. Hidden completely when exits is empty and activeExit is null.
  await ctrl.load();
  assert.equal(byId["exit-section"].hidden, true);
  assert.equal(byId["exit-offline-row"].hidden, true);

  // 2. Exits present -> shows Off (Direct) + exit options + trust disclosure + scope note (safe textContent only).
  state = {
    ...state,
    exits: [
      {
        pen: "home-pen",
        name: "home-exit",
        service: "home-exit",
        provider: "@alice/home-mini",
        port: 1080,
        up: true,
      },
      {
        pen: "lab-pen",
        name: "lab-exit",
        service: "socks-svc",
        provider: "",
        port: 1081,
        up: false,
      },
    ],
  };
  await ctrl.load();
  assert.equal(byId["exit-section"].hidden, false);
  const exitBtns = collectMatching(byId["exit-list"], (e) => e.tag === "button");
  assert.equal(exitBtns.length, 3);
  assert.equal(
    byId["exit-trust-note"].textContent,
    "@alice/home-mini can see which sites you visit (not HTTPS page contents).",
  );
  assert.equal(
    byId["exit-scope-note"].textContent,
    "Routes browser HTTP/HTTPS + DNS only (not terminal/OS apps).",
  );

  // 3. Chrome click requests best-effort privacy permission; declining privacy STILL enables exit and shows WebRTC warning.
  permHandler = async () => false;
  await exitBtns[1].onclick();
  assert.deepEqual(permRequests.at(-1), { permissions: ["privacy"] });
  assert.deepEqual(sentMessages.at(-1), {
    type: "setActiveExit",
    exit: { pen: "home-pen", name: "home-exit" },
  });
  assert.equal(
    byId["exit-scope-note"].textContent,
    "Routes browser HTTP/HTTPS + DNS only (not terminal/OS apps). WebRTC may reveal your real IP.",
  );

  // 4. Fallback trust disclosure when provider is empty + kill-switch banner when offline.
  state = {
    ...state,
    activeExit: { pen: "lab-pen", name: "lab-exit" },
    activeExitStatus: "offline",
    activeExitEntry: state.exits[1],
    webrtcProtected: true,
  };
  await ctrl.load();
  assert.equal(byId["exit-offline-row"].hidden, false);
  assert.equal(
    byId["exit-trust-note"].textContent,
    "The device running lab-pen/socks-svc can see which sites you visit (not HTTPS page contents).",
  );
  assert.equal(
    byId["exit-scope-note"].textContent,
    "Routes browser HTTP/HTTPS + DNS only (not terminal/OS apps).",
  );

  // Clicking Turn Off button on offline banner sends setActiveExit(null).
  await byId["exit-turn-off-btn"].onclick();
  assert.deepEqual(sentMessages.at(-1), { type: "setActiveExit", exit: null });

  // 5. Firefox permission flow: requests {<all_urls>, privacy}, falls back to {<all_urls>} alone if privacy declined.
  state = { ...state, browser: "firefox", activeExit: null, activeExitStatus: "off" };
  await ctrl.load();
  permRequests.length = 0;
  sentMessages.length = 0;
  permHandler = async (req) => !req.permissions; // decline combined with privacy, accept <all_urls> alone!
  const ffBtns = collectMatching(byId["exit-list"], (e) => e.tag === "button");
  await ffBtns[1].onclick();
  assert.deepEqual(permRequests, [
    { origins: ["<all_urls>"], permissions: ["privacy"] },
    { origins: ["<all_urls>"] },
  ]);
  assert.deepEqual(sentMessages.at(-1), {
    type: "setActiveExit",
    exit: { pen: "home-pen", name: "home-exit" },
  });

  // 6. Firefox declining <all_urls> itself MUST NOT send setActiveExit and shows inline error.
  state = { ...state, browser: "firefox", activeExit: null, activeExitStatus: "off" };
  await ctrl.load();
  sentMessages.length = 0;
  permHandler = async () => false;
  const ffBtns2 = collectMatching(byId["exit-list"], (e) => e.tag === "button");
  await ffBtns2[1].onclick();
  assert.equal(sentMessages.length, 0);
  assert.equal(byId["exit-error-row"].hidden, false);
  assert.match(byId["exit-error-row"].textContent, /all-sites permission/i);

  // 7. Unenforceable state (other_extension and policy): renders "not protected" red pill,
  //    exact honest copy, hides offline "traffic blocked" banner, and Turn Off clears activeExit.
  for (const [conflictKind, expectedBanner] of [
    [
      "other_extension",
      "Browser Exit is not active — another extension controls browser proxy settings. Your traffic is not going through the exit and is not blocked.",
    ],
    [
      "policy",
      "Browser Exit is not active — an organization policy locks browser proxy settings. Your traffic is not going through the exit and is not blocked.",
    ],
  ]) {
    state = {
      ...state,
      browser: "chrome",
      conflict: conflictKind,
      conflictDetail:
        conflictKind === "policy"
          ? "Browser proxy settings are locked by an organization policy."
          : "Another browser extension controls proxy settings in this profile.",
      activeExit: { pen: "home-pen", name: "home-exit" },
      activeExitStatus: "unenforceable",
      activeExitEntry: state.exits[0],
      exitError: "",
      webrtcProtected: false,
    };
    await ctrl.load();
    assert.equal(byId["exit-status-pill"].className, "pill exit-unenforceable", conflictKind);
    assert.equal(byId["exit-status-pill"].textContent, "not protected", conflictKind);
    assert.equal(byId["exit-offline-row"].hidden, true, "must NEVER show traffic-blocked banner when unenforceable");
    assert.equal(byId["exit-unenforceable-row"].hidden, false, conflictKind);
    assert.equal(byId["exit-unenforceable-text"].textContent, expectedBanner, conflictKind);
    assert.equal(byId["exit-unenforceable-text"].textContent.includes("traffic blocked"), false);

    sentMessages.length = 0;
    await byId["exit-unenforceable-off-btn"].onclick();
    assert.deepEqual(sentMessages.at(-1), { type: "setActiveExit", exit: null });
  }
});
