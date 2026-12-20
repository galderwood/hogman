import { ZONE_SUFFIX } from "./constants.js";
import { isValidV2PenSlug, normalizeHost } from "./pac.js";
import {
  formatSharesOmittedNotice,
  getRenderablePenShareState,
  isPenActiveForLinks,
  linksAllowed,
} from "./state.js";

// parsePenHash extracts a strictly validated pen slug from window.location.hash
// (e.g. "#pen=myfarm" -> "myfarm"), returning "" for missing or invalid values.
export function parsePenHash(rawHash) {
  if (typeof rawHash !== "string" || !rawHash) return "";
  const trimmed = rawHash.startsWith("#") ? rawHash.slice(1) : rawHash;
  if (!trimmed) return "";
  const params = new URLSearchParams(trimmed);
  const rawPen = params.get("pen");
  if (!rawPen) return "";
  const pen = normalizeHost(rawPen);
  return isValidV2PenSlug(pen) ? pen : "";
}

function shareMatchesQuery(share, penEntry, normQuery) {
  if (!normQuery) return true;
  const haystacks = [
    share.display_name,
    share.name,
    share.subpen || "",
    penEntry.pen,
    penEntry.zone,
    share.url,
  ];
  for (const h of haystacks) {
    if (typeof h === "string" && h.toLowerCase().includes(normQuery)) {
      return true;
    }
  }
  return false;
}

// groupAndFilterShares collects strictly verified shares from enabled active
// pens only (gated on `linksAllowed`), applies optional pen selection and
// instant text search, preserves whole-pen D-56 `sharesOmitted` notices, and
// groups shares by Pen and Sub-Pen ("Main" first, then sorted Sub-Pens).
export function groupAndFilterShares(
  entries,
  {
    state,
    paused = false,
    nativeError = "",
    proxyError = "",
    conflict = "",
    missingHostPermission = false,
    selectedPen = "",
    query = "",
  } = {},
) {
  const gateState =
    state !== undefined
      ? state
      : { paused, nativeError, proxyError, conflict, missingHostPermission };
  if (!linksAllowed(gateState)) {
    return {
      activePens: [],
      effectiveSelectedPen: "",
      missingRequestedPen: "",
      totalShareCount: 0,
      matchedShareCount: 0,
      penSections: [],
    };
  }

  const safeEntries = Array.isArray(entries) ? entries : [];
  const activePens = [];
  for (const entry of safeEntries) {
    if (!isPenActiveForLinks(entry, gateState)) continue;
    const shareState = getRenderablePenShareState(entry, gateState);
    activePens.push({
      pen: normalizeHost(entry.pen),
      zone: entry.zone,
      shares: shareState.shares,
      sharesOmitted: shareState.sharesOmitted,
      shareCount: shareState.shareCount,
    });
  }
  activePens.sort((a, b) => a.pen.localeCompare(b.pen));

  const wantedPen = isValidV2PenSlug(normalizeHost(selectedPen))
    ? normalizeHost(selectedPen)
    : "";
  let effectiveSelectedPen = "";
  let missingRequestedPen = "";
  if (wantedPen) {
    if (activePens.some((p) => p.pen === wantedPen)) {
      effectiveSelectedPen = wantedPen;
    } else {
      missingRequestedPen = wantedPen;
    }
  }

  let totalShareCount = 0;
  for (const p of activePens) {
    totalShareCount += p.shareCount;
  }

  const visiblePens = effectiveSelectedPen
    ? activePens.filter((p) => p.pen === effectiveSelectedPen)
    : activePens;

  const normQuery = typeof query === "string" ? query.trim().toLowerCase() : "";
  const penSections = [];
  let matchedShareCount = 0;

  for (const penEntry of visiblePens) {
    if (penEntry.sharesOmitted) {
      penSections.push({
        pen: penEntry.pen,
        zone: penEntry.zone,
        shareCount: penEntry.shareCount,
        sharesOmitted: true,
        groups: [],
      });
      continue;
    }

    const matched = penEntry.shares.filter((share) =>
      shareMatchesQuery(share, penEntry, normQuery),
    );
    if (matched.length === 0) continue;
    matchedShareCount += matched.length;

    const mainShares = [];
    const subpenMap = new Map();
    for (const share of matched) {
      if (!share.subpen) {
        mainShares.push(share);
      } else {
        let bucket = subpenMap.get(share.subpen);
        if (!bucket) {
          bucket = [];
          subpenMap.set(share.subpen, bucket);
        }
        bucket.push(share);
      }
    }

    const groups = [];
    if (mainShares.length > 0) {
      groups.push({
        subpen: "",
        label: "Main",
        shares: mainShares,
      });
    }
    const sortedSubpens = [...subpenMap.keys()].sort((a, b) => a.localeCompare(b));
    for (const sp of sortedSubpens) {
      groups.push({
        subpen: sp,
        label: sp,
        shares: subpenMap.get(sp),
      });
    }

    penSections.push({
      pen: penEntry.pen,
      zone: penEntry.zone,
      shareCount: matched.length,
      sharesOmitted: false,
      groups,
    });
  }

  return {
    activePens,
    effectiveSelectedPen,
    missingRequestedPen,
    totalShareCount,
    matchedShareCount,
    penSections,
  };
}

function formatShareHost(url) {
  return url.replace(/^https:\/\//, "").replace(/\/$/, "");
}

// createHomeController isolates Pen Home rendering, hash selection, instant
// search filtering, and background state IPC for Node unit testing.
export function createHomeController(doc, api, win = null) {
  let currentState = null;
  let selectedPen = parsePenHash(win?.location?.hash || "");
  let searchQuery = "";

  async function sendMessage(msg) {
    try {
      return (await api.runtime.sendMessage(msg)) || {};
    } catch (_) {
      return {};
    }
  }

  function updateHash(pen) {
    if (!win) return;
    const nextHash = pen ? `#pen=${encodeURIComponent(pen)}` : "";
    try {
      if (win.history && typeof win.history.replaceState === "function") {
        const base =
          typeof win.location?.pathname === "string"
            ? `${win.location.pathname}${win.location.search || ""}`
            : "home.html";
        win.history.replaceState(null, "", `${base}${nextHash}`);
      } else if (win.location) {
        win.location.hash = nextHash;
      }
    } catch (_) {
      // Ignore history/location errors in restricted environments.
    }
  }

  function renderIPCError() {
    const banner = doc.getElementById("banner");
    const pausedRow = doc.getElementById("paused-row");
    const notice = doc.getElementById("selection-notice");
    const switcher = doc.getElementById("pen-switcher");
    const summary = doc.getElementById("results-summary");
    const directory = doc.getElementById("directory");
    const empty = doc.getElementById("empty");

    banner.textContent =
      "Could not communicate with the Hogman extension background worker. Click Refresh.";
    banner.hidden = false;
    pausedRow.hidden = true;
    notice.hidden = true;
    switcher.textContent = "";
    summary.textContent = "";
    directory.textContent = "";
    empty.hidden = true;
  }

  function render(st) {
    currentState = st;
    const banner = doc.getElementById("banner");
    const pausedRow = doc.getElementById("paused-row");
    const notice = doc.getElementById("selection-notice");
    const switcher = doc.getElementById("pen-switcher");
    const summary = doc.getElementById("results-summary");
    const directory = doc.getElementById("directory");
    const empty = doc.getElementById("empty");

    const allowLinks = linksAllowed(st);
    const isPaused = Boolean(st && st.paused);
    banner.hidden = true;
    pausedRow.hidden = !isPaused;
    notice.hidden = true;

    if (!st || typeof st !== "object") {
      banner.textContent =
        "Share links are disabled because Hogman extension state is unavailable. Click Refresh.";
      banner.hidden = false;
    } else if (st.nativeError) {
      banner.textContent = `Could not reach hogman-native-host (${st.nativeError}). Share links are disabled until reconnected; run "hogman browser-setup" in a terminal.`;
      banner.hidden = false;
    } else if (st.proxyError) {
      banner.textContent = `Could not update browser proxy settings (${st.proxyError}). Share links are disabled until proxy routing is active.`;
      banner.hidden = false;
    } else if (st.conflict === "other_extension" || st.conflict === "policy") {
      const detail = st.conflictDetail || "Another extension or browser policy controls proxy settings.";
      banner.textContent = `${detail} Share links are disabled because Hogman proxy routing is inactive.`;
      banner.hidden = false;
    } else if (st.conflict === "os_proxy") {
      const detail = st.conflictDetail || "non-Hogman OS proxy";
      banner.textContent = `A non-Hogman system proxy is active (${detail}). Share links are disabled while Hogman is stepped aside; open the Hogman popup to review proxy override settings.`;
      banner.hidden = false;
    } else if (st.conflict) {
      const detail = st.conflictDetail ? ` (${st.conflictDetail})` : "";
      banner.textContent = `Proxy conflict active${detail}. Share links are disabled because Hogman proxy routing is inactive.`;
      banner.hidden = false;
    } else if (st.missingHostPermission) {
      banner.textContent =
        `Firefox has not granted host permission for *.${ZONE_SUFFIX}. Share links are disabled until you grant host permission in the Hogman popup.`;
      banner.hidden = false;
    }

    switcher.textContent = "";
    summary.textContent = "";
    directory.textContent = "";
    empty.hidden = true;

    if (!allowLinks) {
      return;
    }

    const view = groupAndFilterShares(st.entries, {
      state: st,
      selectedPen,
      query: searchQuery,
    });

    if (view.missingRequestedPen) {
      notice.textContent = `Pen "${view.missingRequestedPen}" is not currently enabled or active in this browser profile.`;
      notice.hidden = false;
    }

    if (view.activePens.length > 0) {
      const allBtn = doc.createElement("button");
      allBtn.type = "button";
      allBtn.className = view.effectiveSelectedPen ? "pen-tab" : "pen-tab selected";
      allBtn.setAttribute("aria-pressed", view.effectiveSelectedPen ? "false" : "true");

      const allLabel = doc.createElement("span");
      allLabel.textContent = "All Pens";
      allBtn.appendChild(allLabel);

      const anyOmittedWithoutCount = view.activePens.some(
        (p) => p.sharesOmitted && p.shareCount === 0,
      );
      const allCount = doc.createElement("span");
      allCount.className = "pen-tab-count";
      allCount.textContent =
        anyOmittedWithoutCount && view.totalShareCount === 0
          ? "\u2014"
          : String(view.totalShareCount);
      allBtn.appendChild(allCount);

      allBtn.onclick = () => {
        selectedPen = "";
        updateHash("");
        if (currentState) render(currentState);
      };
      switcher.appendChild(allBtn);

      for (const penItem of view.activePens) {
        const btn = doc.createElement("button");
        btn.type = "button";
        const isSel = view.effectiveSelectedPen === penItem.pen;
        btn.className = isSel ? "pen-tab selected" : "pen-tab";
        btn.setAttribute("aria-pressed", isSel ? "true" : "false");

        const label = doc.createElement("span");
        label.textContent = penItem.pen;
        btn.appendChild(label);

        const count = doc.createElement("span");
        count.className = "pen-tab-count";
        count.textContent =
          penItem.sharesOmitted && penItem.shareCount === 0
            ? "\u2014"
            : String(penItem.shareCount);
        btn.appendChild(count);

        btn.onclick = () => {
          selectedPen = penItem.pen;
          updateHash(penItem.pen);
          if (currentState) render(currentState);
        };
        switcher.appendChild(btn);
      }
    }

    if (view.activePens.length === 0) {
      empty.textContent =
        "No active pens enabled in this browser profile. Open the Hogman extension popup to enable a pen.";
      empty.hidden = false;
      return;
    }

    const trimmedQuery = searchQuery.trim();
    if (view.penSections.length === 0) {
      if (trimmedQuery) {
        empty.textContent = `No shares match "${trimmedQuery}".`;
      } else if (view.effectiveSelectedPen) {
        empty.textContent = `No HTTP shares available in ${view.effectiveSelectedPen} yet.`;
      } else {
        empty.textContent = "No HTTP shares available in your enabled pens yet.";
      }
      empty.hidden = false;
      return;
    }

    const omittedSections = view.penSections.filter((s) => s.sharesOmitted);
    const listedSections = view.penSections.filter((s) => !s.sharesOmitted);
    if (omittedSections.length === 0) {
      const shareWord = view.matchedShareCount === 1 ? "share" : "shares";
      const penWord = view.penSections.length === 1 ? "pen" : "pens";
      summary.textContent = trimmedQuery
        ? `${view.matchedShareCount} matching ${shareWord} across ${view.penSections.length} ${penWord}`
        : `${view.matchedShareCount} ${shareWord} across ${view.penSections.length} ${penWord}`;
    } else if (listedSections.length === 0) {
      const penWord = omittedSections.length === 1 ? "pen" : "pens";
      summary.textContent = `Share lists omitted for ${omittedSections.length} ${penWord}; run hogman share list.`;
    } else {
      const shareWord = view.matchedShareCount === 1 ? "share" : "shares";
      const listedWord = listedSections.length === 1 ? "pen" : "pens";
      const omittedWord = omittedSections.length === 1 ? "pen" : "pens";
      summary.textContent = `${view.matchedShareCount} listed ${shareWord} across ${listedSections.length} ${listedWord} (${omittedSections.length} ${omittedWord} omitted)`;
    }

    for (const section of view.penSections) {
      const secEl = doc.createElement("section");
      secEl.className = "pen-section";

      const hdr = doc.createElement("div");
      hdr.className = "pen-section-hdr";

      const title = doc.createElement("h2");
      title.className = "pen-section-title";
      title.textContent = section.zone;
      hdr.appendChild(title);

      const meta = doc.createElement("div");
      meta.className = "pen-section-meta";

      const pill = doc.createElement("span");
      pill.className = "pill-active";
      pill.textContent = "active";
      meta.appendChild(pill);

      const countSpan = doc.createElement("span");
      if (section.sharesOmitted) {
        countSpan.textContent =
          section.shareCount > 0 ? `${section.shareCount} shares (omitted)` : "shares omitted";
      } else {
        countSpan.textContent = `${section.shareCount} ${section.shareCount === 1 ? "share" : "shares"}`;
      }
      meta.appendChild(countSpan);

      hdr.appendChild(meta);
      secEl.appendChild(hdr);

      if (section.sharesOmitted) {
        const omittedNotice = doc.createElement("p");
        omittedNotice.className = "share-omitted-notice";
        omittedNotice.textContent = formatSharesOmittedNotice(section.shareCount);
        secEl.appendChild(omittedNotice);
        directory.appendChild(secEl);
        continue;
      }

      for (const group of section.groups) {
        const groupEl = doc.createElement("div");
        groupEl.className = "subpen-group";

        const heading = doc.createElement("h3");
        heading.className = "subpen-heading";
        if (group.subpen) {
          const prefix = doc.createElement("span");
          prefix.textContent = "Sub-Pen";
          heading.appendChild(prefix);

          const badge = doc.createElement("span");
          badge.className = "subpen-badge";
          badge.textContent = group.subpen;
          heading.appendChild(badge);
        } else {
          heading.textContent = group.label;
        }
        groupEl.appendChild(heading);

        const grid = doc.createElement("div");
        grid.className = "card-grid";

        for (const share of group.shares) {
          const card = doc.createElement("a");
          card.className = "share-card";
          card.href = share.url;
          card.target = "_blank";
          card.rel = "noopener noreferrer";
          card.title = share.url;
          card.setAttribute("href", share.url);
          card.setAttribute("target", "_blank");
          card.setAttribute("rel", "noopener noreferrer");

          const cardTop = doc.createElement("div");
          cardTop.className = "card-top";

          const cardTitle = doc.createElement("span");
          cardTitle.className = "card-title";
          cardTitle.textContent = share.display_name || share.name;
          cardTop.appendChild(cardTitle);

          if (share.subpen) {
            const spBadge = doc.createElement("span");
            spBadge.className = "subpen-badge";
            spBadge.textContent = share.subpen;
            cardTop.appendChild(spBadge);
          }

          const cardUrl = doc.createElement("span");
          cardUrl.className = "card-url";
          cardUrl.textContent = formatShareHost(share.url);

          card.appendChild(cardTop);
          card.appendChild(cardUrl);
          grid.appendChild(card);
        }

        groupEl.appendChild(grid);
        secEl.appendChild(groupEl);
      }

      directory.appendChild(secEl);
    }
  }

  async function load() {
    const resp = await sendMessage({ type: "get_state" });
    if (resp && resp.state) render(resp.state);
    else renderIPCError();
  }

  const refreshBtn = doc.getElementById("refresh");
  refreshBtn.onclick = async () => {
    refreshBtn.disabled = true;
    try {
      const resp = await sendMessage({ type: "refresh" });
      if (resp && resp.state) render(resp.state);
      else renderIPCError();
    } finally {
      refreshBtn.disabled = false;
    }
  };

  const searchInput = doc.getElementById("search-input");
  searchInput.oninput = () => {
    searchQuery = typeof searchInput.value === "string" ? searchInput.value : "";
    if (currentState) render(currentState);
  };

  if (win && typeof win.addEventListener === "function") {
    win.addEventListener("hashchange", () => {
      selectedPen = parsePenHash(win.location?.hash || "");
      if (currentState) render(currentState);
    });
  }

  if (api.runtime?.onMessage && typeof api.runtime.onMessage.addListener === "function") {
    api.runtime.onMessage.addListener((msg) => {
      if (msg && msg.type === "state_updated" && msg.state) {
        render(msg.state);
      }
    });
  }

  return {
    load,
    render,
    setSearchQuery(q) {
      searchQuery = typeof q === "string" ? q : "";
      searchInput.value = searchQuery;
      if (currentState) render(currentState);
    },
    selectPen(pen) {
      selectedPen = parsePenHash(`#pen=${encodeURIComponent(pen || "")}`);
      updateHash(selectedPen);
      if (currentState) render(currentState);
    },
  };
}

if (typeof document !== "undefined") {
  const api = typeof browser !== "undefined" ? browser : chrome;
  createHomeController(document, api, typeof window !== "undefined" ? window : null).load();
}
