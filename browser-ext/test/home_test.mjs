import assert from "node:assert/strict";
import test from "node:test";

import {
  createHomeController,
  groupAndFilterShares,
  parsePenHash,
} from "../src/shared/home.js";

class FakeElement {
  constructor(tag, id = "") {
    this.tag = tag;
    this.id = id;
    this.type = "";
    this.value = "";
    this.disabled = false;
    this.hidden = false;
    this.title = "";
    this.className = "";
    this.children = [];
    this.attrs = {};
    this._text = "";
    this.onclick = null;
    this.oninput = null;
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
}

function collectMatching(el, pred, out = []) {
  if (pred(el)) out.push(el);
  for (const child of el.children) collectMatching(child, pred, out);
  return out;
}

function makeFakeHomeDOM(initialHash = "") {
  const byId = {};
  for (const id of [
    "search-input",
    "refresh",
    "banner",
    "paused-row",
    "selection-notice",
    "pen-switcher",
    "results-summary",
    "directory",
    "empty",
  ]) {
    byId[id] = new FakeElement(id === "search-input" ? "input" : "div", id);
  }
  byId.banner.hidden = true;
  byId["paused-row"].hidden = true;
  byId["selection-notice"].hidden = true;
  byId.empty.hidden = true;

  const doc = {
    getElementById(id) {
      const el = byId[id];
      if (!el) throw new Error(`unexpected getElementById(${id})`);
      return el;
    },
    createElement(tag) {
      return new FakeElement(tag);
    },
  };

  const hashListeners = [];
  const win = {
    location: {
      pathname: "/home.html",
      search: "",
      hash: initialHash,
    },
    history: {
      replaced: [],
      replaceState(_st, _title, url) {
        this.replaced.push(url);
        const hashIdx = url.indexOf("#");
        win.location.hash = hashIdx === -1 ? "" : url.slice(hashIdx);
      },
    },
    addEventListener(event, fn) {
      if (event === "hashchange") hashListeners.push(fn);
    },
    emitHashChange(nextHash) {
      win.location.hash = nextHash;
      for (const fn of hashListeners) fn();
    },
  };

  return { doc, byId, win };
}

test("parsePenHash strictly validates pen slug hashes and rejects malformed inputs", () => {
  assert.equal(parsePenHash("#pen=myfarm"), "myfarm");
  assert.equal(parsePenHash("#pen=42FARM"), "42farm");
  assert.equal(parsePenHash("#foo=1&pen=alpha-1"), "alpha-1");
  assert.equal(parsePenHash(""), "");
  assert.equal(parsePenHash("#"), "");
  assert.equal(parsePenHash("#pen=ab"), "");
  assert.equal(parsePenHash("#pen=bad--slug"), "");
  assert.equal(parsePenHash("#pen=../etc/passwd"), "");
  assert.equal(parsePenHash("#pen=javascript:alert(1)"), "");
});

test("home pre-selects #pen=<slug>, groups Main vs Sub-Pens, switches pens, and handles missing/disabled hash fail-closed", async () => {
  const entries = [
    {
      pen: "alpha",
      apex: "p.hogpen.network",
      zone: "alpha.p.hogpen.network",
      port: 54321,
      up: true,
      allowedByProfile: true,
      routeStatus: "active",
      shares: [
        { name: "photos", display_name: "Photos", url: "https://photos--alpha.p.hogpen.network/" },
        { name: "docs", display_name: "Eng Docs", url: "https://docs--eng--alpha.p.hogpen.network/", subpen: "eng" },
        { name: "metrics", display_name: "Ops Metrics", url: "https://metrics--ops--alpha.p.hogpen.network/", subpen: "ops" },
        { name: "builds", display_name: "Eng Builds", url: "https://builds--eng--alpha.p.hogpen.network/", subpen: "eng" },
      ],
    },
    {
      pen: "beta",
      apex: "p.hogpen.network",
      zone: "beta.p.hogpen.network",
      port: 54322,
      up: true,
      allowedByProfile: true,
      routeStatus: "active",
      shares: [
        { name: "wiki", display_name: "Team Wiki", url: "https://wiki--beta.p.hogpen.network/" },
      ],
    },
    {
      pen: "secret",
      apex: "p.hogpen.network",
      zone: "secret.p.hogpen.network",
      port: 54323,
      up: true,
      allowedByProfile: false,
      routeStatus: "disabled",
      shares: [
        { name: "hidden", display_name: "Hidden", url: "https://hidden--secret.p.hogpen.network/" },
      ],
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
            entries,
          },
        };
      },
    },
  };

  // 1. Opening with #pen=alpha pre-selects alpha and groups Main -> eng -> ops.
  const { doc, byId, win } = makeFakeHomeDOM("#pen=alpha");
  const ctrl = createHomeController(doc, api, win);
  await ctrl.load();

  assert.equal(byId["selection-notice"].hidden, true);
  const tabs = collectMatching(byId["pen-switcher"], (e) => e.tag === "button");
  assert.equal(tabs.length, 3, "All Pens + 2 active pens (disabled `secret` excluded)");
  assert.equal(tabs[0].className, "pen-tab");
  assert.equal(tabs[1].className, "pen-tab selected");
  assert.equal(tabs[2].className, "pen-tab");

  const sections = collectMatching(byId.directory, (e) => e.className === "pen-section");
  assert.equal(sections.length, 1);
  assert.equal(
    collectMatching(sections[0], (e) => e.className === "pen-section-title")[0].textContent,
    "alpha.p.hogpen.network",
  );

  const groupHeadings = collectMatching(sections[0], (e) => e.className === "subpen-heading");
  assert.equal(groupHeadings.length, 3);
  assert.equal(groupHeadings[0].textContent, "Main");
  assert.equal(
    collectMatching(groupHeadings[1], (e) => e.className === "subpen-badge")[0].textContent,
    "eng",
  );
  assert.equal(
    collectMatching(groupHeadings[2], (e) => e.className === "subpen-badge")[0].textContent,
    "ops",
  );

  const cards = collectMatching(byId.directory, (e) => e.className === "share-card");
  assert.deepEqual(
    cards.map((c) => c.href),
    [
      "https://photos--alpha.p.hogpen.network/",
      "https://docs--eng--alpha.p.hogpen.network/",
      "https://builds--eng--alpha.p.hogpen.network/",
      "https://metrics--ops--alpha.p.hogpen.network/",
    ],
  );
  for (const card of cards) {
    assert.equal(card.target, "_blank");
    assert.equal(card.rel, "noopener noreferrer");
    assert.equal(card.attrs.rel, "noopener noreferrer");
  }

  // 2. Clicking "All Pens" shows both alpha and beta (still never `secret`).
  tabs[0].onclick();
  assert.equal(win.location.hash, "");
  const allCards = collectMatching(byId.directory, (e) => e.className === "share-card");
  assert.equal(allCards.length, 5);
  assert.equal(
    allCards.some((c) => c.href.includes("secret")),
    false,
    "disabled pen shares must never appear",
  );

  // 3. Requesting disabled pen via #pen=secret shows non-blocking notice and hides disabled shares.
  win.emitHashChange("#pen=secret");
  assert.equal(byId["selection-notice"].hidden, false);
  assert.match(byId["selection-notice"].textContent, /secret/);
  const afterDisabledHashCards = collectMatching(byId.directory, (e) => e.className === "share-card");
  assert.equal(
    afterDisabledHashCards.some((c) => c.href.includes("secret")),
    false,
  );
});

test("home search scales across 20 pens / 400 shares and filters by display_name, name, subpen, pen, and url", () => {
  const entries = [];
  for (let p = 1; p <= 20; p++) {
    const pen = `pen${String(p).padStart(2, "0")}`;
    const shares = [];
    for (let s = 1; s <= 20; s++) {
      const slug = `app${String(s).padStart(2, "0")}`;
      const subpen = s > 15 ? "ops" : s > 10 ? "eng" : undefined;
      const url = subpen
        ? `https://${slug}--${subpen}--${pen}.p.hogpen.network/`
        : `https://${slug}--${pen}.p.hogpen.network/`;
      shares.push({
        name: slug,
        display_name: `Service ${p}-${s}`,
        url,
        ...(subpen ? { subpen } : {}),
      });
    }
    entries.push({
      pen,
      apex: "p.hogpen.network",
      zone: `${pen}.p.hogpen.network`,
      port: 54000 + p,
      up: true,
      allowedByProfile: true,
      routeStatus: "active",
      shares,
    });
  }

  const all = groupAndFilterShares(entries);
  assert.equal(all.activePens.length, 20);
  assert.equal(all.totalShareCount, 400);
  assert.equal(all.matchedShareCount, 400);

  // Search by display_name.
  const byDisplay = groupAndFilterShares(entries, { query: "Service 17-12" });
  assert.equal(byDisplay.matchedShareCount, 1);
  assert.equal(byDisplay.penSections[0].pen, "pen17");
  assert.equal(byDisplay.penSections[0].groups[0].label, "eng");

  // Search by subpen across all 20 pens (5 ops shares per pen = 100 matches).
  const bySubpen = groupAndFilterShares(entries, { query: "ops" });
  assert.equal(bySubpen.matchedShareCount, 100);
  assert.equal(bySubpen.penSections.length, 20);

  // Search by pen slug (20 shares).
  const byPen = groupAndFilterShares(entries, { query: "pen03" });
  assert.equal(byPen.matchedShareCount, 20);
  assert.equal(byPen.penSections.length, 1);

  // Search by exact share URL.
  const byUrl = groupAndFilterShares(entries, {
    query: "https://app19--ops--pen20.p.hogpen.network/",
  });
  assert.equal(byUrl.matchedShareCount, 1);
});

test("home strictly rejects malicious URLs, escapes display_name via textContent only, hides paused/quarantined pens, and refreshes cleanly", async () => {
  const { doc, byId, win } = makeFakeHomeDOM();
  let paused = false;
  let refreshCount = 0;
  let pushListener = null;

  const makeState = () => ({
    browser: "chrome",
    paused,
    nativeError: "",
    proxyError: "",
    conflict: "",
    conflictDetail: "",
    entries: [
      {
        pen: "myfarm",
        apex: "p.hogpen.network",
        zone: "myfarm.p.hogpen.network",
        port: 54321,
        up: true,
        allowedByProfile: true,
        routeStatus: "active",
        shares: [
          {
            name: "safe",
            display_name: "Safe <img src=x onerror=alert(1)> App",
            url: "https://safe--myfarm.p.hogpen.network/",
          },
          { name: "xss", display_name: "JS", url: "javascript:alert(1)" },
          { name: "http", display_name: "HTTP", url: "http://http--myfarm.p.hogpen.network/" },
          { name: "evil", display_name: "Off Apex", url: "https://evil--myfarm.evil.com/" },
          { name: "other", display_name: "Wrong Pen", url: "https://other--otherpen.p.hogpen.network/" },
        ],
      },
      {
        pen: "quar",
        apex: "p.hogpen.network",
        zone: "quar.p.hogpen.network",
        port: 0,
        up: false,
        allowedByProfile: true,
        quarantined: true,
        routeStatus: "quarantined",
        shares: [
          { name: "app", display_name: "Quar App", url: "https://app--quar.p.hogpen.network/" },
        ],
      },
    ],
  });

  const api = {
    runtime: {
      async sendMessage(msg) {
        if (msg.type === "refresh") refreshCount++;
        return { state: makeState() };
      },
      onMessage: {
        addListener(fn) {
          pushListener = fn;
        },
      },
    },
  };

  const ctrl = createHomeController(doc, api, win);
  await ctrl.load();

  const cards = collectMatching(byId.directory, (e) => e.className === "share-card");
  assert.equal(cards.length, 1, "all malicious URLs and quarantined pens must be rejected");
  assert.equal(cards[0].href, "https://safe--myfarm.p.hogpen.network/");
  assert.equal("innerHTML" in cards[0], false);
  const titleEl = collectMatching(cards[0], (e) => e.className === "card-title")[0];
  assert.equal(titleEl.textContent, "Safe <img src=x onerror=alert(1)> App");
  assert.equal("innerHTML" in titleEl, false);

  // Instant search with no match renders clean empty state via textContent.
  byId["search-input"].value = "does-not-exist";
  byId["search-input"].oninput();
  assert.equal(collectMatching(byId.directory, (e) => e.className === "share-card").length, 0);
  assert.equal(byId.empty.hidden, false);
  assert.equal(byId.empty.textContent, 'No shares match "does-not-exist".');

  // Clear search + trigger Refresh button.
  byId["search-input"].value = "";
  byId["search-input"].oninput();
  await byId.refresh.onclick();
  assert.equal(refreshCount, 1);
  assert.equal(byId.refresh.disabled, false);
  assert.equal(collectMatching(byId.directory, (e) => e.className === "share-card").length, 1);

  // Live state_updated push with paused=true hides all cards and shows paused banner.
  assert.equal(typeof pushListener, "function");
  paused = true;
  pushListener({ type: "state_updated", state: makeState() });
  assert.equal(byId["paused-row"].hidden, false);
  assert.equal(collectMatching(byId.directory, (e) => e.className === "share-card").length, 0);
});

test("home hides all share cards and renders fail-closed notice for every blocking state in linksAllowed(st)", async () => {
  const entries = [
    {
      pen: "myfarm",
      apex: "p.hogpen.network",
      zone: "myfarm.p.hogpen.network",
      port: 54321,
      up: true,
      allowedByProfile: true,
      routeStatus: "active",
      shares: [
        { name: "photos", display_name: "Photos", url: "https://photos--myfarm.p.hogpen.network/" },
        { name: "docs", display_name: "Docs", url: "https://docs--eng--myfarm.p.hogpen.network/", subpen: "eng" },
      ],
    },
  ];
  const baseState = {
    browser: "chrome",
    paused: false,
    nativeError: "",
    proxyError: "",
    conflict: "",
    conflictDetail: "",
    missingHostPermission: false,
    entries,
  };

  let current = baseState;
  const { doc, byId, win } = makeFakeHomeDOM();
  const api = {
    runtime: {
      async sendMessage() {
        return { state: current };
      },
    },
  };
  const ctrl = createHomeController(doc, api, win);

  // Baseline healthy state renders 2 cards.
  await ctrl.load();
  assert.equal(collectMatching(byId.directory, (e) => e.className === "share-card").length, 2);

  const blockingCases = [
    ["paused", { ...baseState, paused: true }, "paused-row", null],
    ["nativeError", { ...baseState, nativeError: "disconnected" }, "banner", /hogman-native-host.*disabled/i],
    ["proxyError", { ...baseState, proxyError: "denied" }, "banner", /proxy settings.*disabled/i],
    ["conflict:other_extension", { ...baseState, conflict: "other_extension", conflictDetail: "Another VPN controls proxy." }, "banner", /Another VPN controls proxy.*disabled/i],
    ["conflict:policy", { ...baseState, conflict: "policy", conflictDetail: "Locked by org policy." }, "banner", /Locked by org policy.*disabled/i],
    ["conflict:os_proxy", { ...baseState, conflict: "os_proxy", conflictDetail: "Corporate PAC" }, "banner", /Corporate PAC.*disabled/i],
    ["missingHostPermission (Firefox)", { ...baseState, browser: "firefox", missingHostPermission: true }, "banner", /host permission.*disabled/i],
  ];

  for (const [label, blockedState, noticeElId, pattern] of blockingCases) {
    // Pure helper must also fail closed for every blocking state.
    const grouped = groupAndFilterShares(entries, { state: blockedState });
    assert.deepEqual(grouped.activePens, [], `groupAndFilterShares activePens must be [] for ${label}`);
    assert.deepEqual(grouped.penSections, [], `groupAndFilterShares penSections must be [] for ${label}`);
    assert.equal(grouped.totalShareCount, 0, `totalShareCount must be 0 for ${label}`);

    current = blockedState;
    await ctrl.load();
    assert.equal(
      collectMatching(byId.directory, (e) => e.tag === "a").length,
      0,
      `home must render ZERO <a> links for ${label}`,
    );
    assert.equal(
      collectMatching(byId.directory, (e) => e.className === "share-card").length,
      0,
      `home must render ZERO share cards for ${label}`,
    );
    assert.equal(
      byId["pen-switcher"].children.length,
      0,
      `home must clear pen switcher tabs for ${label}`,
    );
    assert.equal(byId[noticeElId].hidden, false, `${noticeElId} must be visible for ${label}`);
    if (pattern) {
      assert.match(byId[noticeElId].textContent, pattern, `${noticeElId} text mismatch for ${label}`);
    }
  }
});

test("home renders explicit non-clickable notice for omitted (>64) share lists without partial truncation or fake counts", async () => {
  const overCapShares = Array.from({ length: 65 }, (_, i) => ({
    name: `app${String(i).padStart(3, "0")}`,
    display_name: `App ${i}`,
    url: `https://app${String(i).padStart(3, "0")}--overpen.p.hogpen.network/`,
  }));
  const entries = [
    {
      pen: "bigpen",
      apex: "p.hogpen.network",
      zone: "bigpen.p.hogpen.network",
      port: 54321,
      up: true,
      allowedByProfile: true,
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
      routeStatus: "active",
      shares: overCapShares,
    },
    {
      pen: "smallpen",
      apex: "p.hogpen.network",
      zone: "smallpen.p.hogpen.network",
      port: 54323,
      up: true,
      allowedByProfile: true,
      routeStatus: "active",
      shares: [
        { name: "wiki", display_name: "Wiki", url: "https://wiki--smallpen.p.hogpen.network/" },
      ],
    },
  ];
  const { doc, byId, win } = makeFakeHomeDOM();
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
            missingHostPermission: false,
            entries,
          },
        };
      },
    },
  };
  const ctrl = createHomeController(doc, api, win);
  await ctrl.load();

  // Only smallpen renders a clickable card; bigpen and overpen render non-clickable notices.
  const cards = collectMatching(byId.directory, (e) => e.className === "share-card");
  assert.deepEqual(
    cards.map((c) => c.href),
    ["https://wiki--smallpen.p.hogpen.network/"],
  );

  const notices = collectMatching(byId.directory, (e) => e.className === "share-omitted-notice");
  assert.deepEqual(
    notices.map((n) => n.textContent),
    [
      "Too many shares to list (72); run hogman share list.",
      "Too many shares to list (65); run hogman share list.",
    ],
  );
  for (const n of notices) {
    assert.equal(collectMatching(n, (e) => e.tag === "a").length, 0);
  }

  // Tab counts reflect true counts (72 + 65 + 1 = 138), never fake 0 or 64.
  const tabCounts = collectMatching(byId["pen-switcher"], (e) => e.className === "pen-tab-count");
  assert.deepEqual(
    tabCounts.map((el) => el.textContent),
    ["138", "72", "65", "1"],
  );
  assert.equal(byId.empty.hidden, true);
});
