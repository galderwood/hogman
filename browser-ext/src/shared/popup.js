import { HOST_PERMISSION_ORIGINS, POPUP_INLINE_SHARE_LIMIT, STORAGE_KEYS } from "./constants.js";
import { shouldWarnMultiPenPrePsl } from "./pac.js";
import {
  buildPenHomeHref,
  describePenDetail,
  formatSharesOmittedNotice,
  getRenderablePenShareState,
  isPenActiveForLinks,
  linksAllowed,
} from "./state.js";

// createPopupController isolates popup rendering, storage toggles, and IPC
// against injected DOM + WebExtension APIs so it can be unit-tested in Node
// without browser globals.
export function createPopupController(doc, api) {
  let currentState = null;

  async function sendMessage(msg) {
    try {
      return (await api.runtime.sendMessage(msg)) || {};
    } catch (_) {
      return {};
    }
  }

  async function storageGet(keys) {
    try {
      return (await api.storage.local.get(keys)) || {};
    } catch (_) {
      return {};
    }
  }

  async function storageSet(obj) {
    try {
      await api.storage.local.set(obj);
    } catch (_) {
      // ignore storage errors; load() will reflect current state
    }
  }

  function setControlsDisabled(disabled) {
    for (const el of doc.querySelectorAll(
      "#pen-list input[type=checkbox], #refresh, #pause, #override-btn, #restore-os-proxy-btn, #perm-btn",
    )) {
      if (disabled) {
        el.dataset.prevDisabled = el.disabled ? "1" : "0";
        el.disabled = true;
      } else {
        if (el.dataset.prevDisabled === "0") {
          // Fresh checkboxes created by render() during an in-flight toggle have
          // prevDisabled === undefined; leave their rendered disabled state intact
          // so squatted/deleted pens are never re-enabled.
          el.disabled = false;
        }
        delete el.dataset.prevDisabled;
      }
    }
  }

  function renderIPCError() {
    const banner = doc.getElementById("banner");
    const empty = doc.getElementById("empty");
    const allSharesLink = getOptionalById("all-shares-link");
    const list = getOptionalById("pen-list");
    banner.textContent = "Could not communicate with the Hogman extension background worker. Click Refresh.";
    banner.hidden = false;
    empty.hidden = true;
    if (allSharesLink) allSharesLink.hidden = true;
    if (list) list.textContent = "";
  }

  function getOptionalById(id) {
    try {
      return doc.getElementById(id);
    } catch (_) {
      return null;
    }
  }

  function render(st) {
    currentState = st;
    const banner = doc.getElementById("banner");
    const permRow = doc.getElementById("perm-row");
    const pausedRow = doc.getElementById("paused-row");
    const overrideRow = doc.getElementById("override-row");
    const overrideText = doc.getElementById("override-text");
    const overrideActiveRow = getOptionalById("override-active-row");
    const overrideActiveText = getOptionalById("override-active-text");
    const incognitoRow = doc.getElementById("incognito-row");
    const multiPenWarningRow = getOptionalById("multi-pen-warning");
    const allSharesLink = getOptionalById("all-shares-link");
    const pauseBtn = doc.getElementById("pause");
    const list = doc.getElementById("pen-list");
    const empty = doc.getElementById("empty");

    pauseBtn.textContent = st.paused ? "Resume" : "Pause";

    banner.hidden = true;
    permRow.hidden = !(st.browser === "firefox" && st.missingHostPermission);
    pausedRow.hidden = !st.paused;
    overrideRow.hidden = true;
    if (overrideActiveRow) overrideActiveRow.hidden = true;
    incognitoRow.hidden = !(st.browser === "firefox" && !st.incognitoAllowed);

    if (st.nativeError) {
      banner.textContent = `Could not reach hogman-native-host (${st.nativeError}). Run "hogman browser-setup" in a terminal.`;
      banner.hidden = false;
    } else if (st.proxyError) {
      banner.textContent = `Could not update browser proxy settings (${st.proxyError}).`;
      banner.hidden = false;
    } else if (st.conflict === "other_extension" || st.conflict === "policy") {
      banner.textContent = st.conflictDetail;
      banner.hidden = false;
    } else if (st.conflict === "os_proxy") {
      overrideText.textContent = `A non-Hogman system proxy is active (${st.conflictDetail}). Hogman stepped aside so your OS proxy keeps working; pen names follow that OS proxy until you override it. Overriding bypasses your OS proxy for non-Hogman browsing in this browser profile.`;
      overrideRow.hidden = false;
    } else if (st.conflict) {
      banner.textContent = st.conflictDetail || "Hogman proxy routing is inactive due to a proxy conflict.";
      banner.hidden = false;
    } else if (st.browser === "chrome" && st.osProxyConflict && st.allowOSProxyOverride && overrideActiveRow && overrideActiveText) {
      const kind = st.osProxyKind || "non-Hogman OS proxy";
      overrideActiveText.textContent = `Hogman is overriding your system proxy (${kind}) in this browser profile. Non-Hogman browsing bypasses the OS proxy until restored.`;
      overrideActiveRow.hidden = false;
    }

    list.textContent = "";
    const entries = Array.isArray(st.entries) ? st.entries : [];
    const allowLinks = linksAllowed(st);
    const hasActivePen = allowLinks && entries.some((e) => isPenActiveForLinks(e, st));
    if (allSharesLink) {
      allSharesLink.hidden = !hasActivePen;
    }
    if (multiPenWarningRow) {
      const showMultiPenWarn =
        Boolean(st.multiPenWarning) ||
        shouldWarnMultiPenPrePsl(entries, { pslListed: Boolean(st.pslListed) });
      multiPenWarningRow.hidden = !showMultiPenWarn;
    }
    empty.hidden = entries.length > 0 || Boolean(st.nativeError || st.proxyError);

    for (const e of entries) {
      const li = doc.createElement("li");
      li.className = "pen-item";

      const row = doc.createElement("div");
      row.className = "pen-row";

      const main = doc.createElement("div");
      main.className = "pen-main";

      const penActive = allowLinks && isPenActiveForLinks(e, st);
      const zoneEl = doc.createElement("div");
      zoneEl.className = "pen-zone";
      if (penActive) {
        const homeHref = buildPenHomeHref(e.pen);
        const zoneLink = doc.createElement("a");
        zoneLink.className = "pen-zone-link";
        zoneLink.href = homeHref;
        zoneLink.target = "_blank";
        zoneLink.rel = "noopener noreferrer";
        zoneLink.title = `Open ${e.zone} Pen Home`;
        zoneLink.setAttribute("href", homeHref);
        zoneLink.setAttribute("target", "_blank");
        zoneLink.setAttribute("rel", "noopener noreferrer");
        zoneLink.textContent = e.zone;
        zoneEl.appendChild(zoneLink);
      } else {
        zoneEl.textContent = e.zone;
      }

      const meta = doc.createElement("div");
      meta.className = "pen-meta";

      const pill = doc.createElement("span");
      pill.className = `pill ${e.routeStatus}`;
      pill.textContent = e.routeStatus;
      meta.appendChild(pill);

      const detail = doc.createElement("span");
      detail.textContent = describePenDetail(e);
      meta.appendChild(detail);

      main.appendChild(zoneEl);
      main.appendChild(meta);

      const toggle = doc.createElement("input");
      toggle.type = "checkbox";
      toggle.checked = Boolean(e.allowedByProfile) && !e.deleted && !e.quarantined;
      toggle.disabled = Boolean(e.squatted || e.deleted || e.quarantined);
      toggle.title = `Allow ${e.zone} in this browser profile`;
      toggle.setAttribute("aria-label", `Allow ${e.zone} in this browser profile`);
      toggle.onchange = async () => {
        setControlsDisabled(true);
        try {
          const prefs = await storageGet([STORAGE_KEYS.enabledZones]);
          const rawEnabled = prefs[STORAGE_KEYS.enabledZones];
          const enabled =
            rawEnabled && typeof rawEnabled === "object" && !Array.isArray(rawEnabled)
              ? { ...rawEnabled }
              : {};
          if (toggle.checked) enabled[e.zone] = true;
          else delete enabled[e.zone];
          await storageSet({ [STORAGE_KEYS.enabledZones]: enabled });
          await load();
        } finally {
          setControlsDisabled(false);
        }
      };

      row.appendChild(main);
      row.appendChild(toggle);
      li.appendChild(row);

      const shareState = getRenderablePenShareState(e, st);
      if (shareState.sharesOmitted) {
        const noticeEl = doc.createElement("p");
        noticeEl.className = "share-omitted-notice";
        noticeEl.textContent = formatSharesOmittedNotice(shareState.shareCount);
        li.appendChild(noticeEl);
      } else if (shareState.shares.length > 0) {
        const shareList = doc.createElement("ul");
        shareList.className = "share-list";
        const visibleShares = shareState.shares.slice(0, POPUP_INLINE_SHARE_LIMIT);
        for (const share of visibleShares) {
          const shareItem = doc.createElement("li");
          shareItem.className = "share-item";

          const link = doc.createElement("a");
          link.className = "share-link";
          link.href = share.url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.title = share.url;
          link.setAttribute("href", share.url);
          link.setAttribute("target", "_blank");
          link.setAttribute("rel", "noopener noreferrer");

          const nameEl = doc.createElement("span");
          nameEl.className = "share-name";
          nameEl.textContent = share.display_name || share.name;
          link.appendChild(nameEl);

          if (share.subpen) {
            const subpenEl = doc.createElement("span");
            subpenEl.className = "share-subpen";
            subpenEl.textContent = share.subpen;
            link.appendChild(subpenEl);
          }

          shareItem.appendChild(link);
          shareList.appendChild(shareItem);
        }

        if (shareState.shares.length > POPUP_INLINE_SHARE_LIMIT) {
          const moreItem = doc.createElement("li");
          moreItem.className = "share-item";

          const moreHref = buildPenHomeHref(e.pen);
          const moreLink = doc.createElement("a");
          moreLink.className = "share-more-link";
          moreLink.href = moreHref;
          moreLink.target = "_blank";
          moreLink.rel = "noopener noreferrer";
          moreLink.setAttribute("href", moreHref);
          moreLink.setAttribute("target", "_blank");
          moreLink.setAttribute("rel", "noopener noreferrer");
          moreLink.textContent = `View all ${shareState.shares.length} shares \u2192`;

          moreItem.appendChild(moreLink);
          shareList.appendChild(moreItem);
        }

        li.appendChild(shareList);
      }

      list.appendChild(li);
    }
  }

  async function withDisabledControls(fn) {
    setControlsDisabled(true);
    try {
      await fn();
    } finally {
      setControlsDisabled(false);
    }
  }

  async function load() {
    const resp = await sendMessage({ type: "get_state" });
    if (resp && resp.state) render(resp.state);
    else renderIPCError();
  }

  doc.getElementById("refresh").onclick = () =>
    withDisabledControls(async () => {
      const resp = await sendMessage({ type: "refresh" });
      if (resp && resp.state) render(resp.state);
      else renderIPCError();
    });

  doc.getElementById("pause").onclick = () =>
    withDisabledControls(async () => {
      if (!currentState) return;
      await storageSet({ [STORAGE_KEYS.paused]: !currentState.paused });
      await load();
    });

  doc.getElementById("override-btn").onclick = () =>
    withDisabledControls(async () => {
      await storageSet({ [STORAGE_KEYS.allowOSProxyOverride]: true });
      await load();
    });

  const restoreBtn = getOptionalById("restore-os-proxy-btn");
  if (restoreBtn) {
    restoreBtn.onclick = () =>
      withDisabledControls(async () => {
        await storageSet({ [STORAGE_KEYS.allowOSProxyOverride]: false });
        await load();
      });
  }

  doc.getElementById("perm-btn").onclick = () =>
    withDisabledControls(async () => {
      if (api.permissions && typeof api.permissions.request === "function") {
        try {
          await api.permissions.request({ origins: [...HOST_PERMISSION_ORIGINS] });
        } catch (_) {
          // ignore rejection; load() will reflect current permission state
        }
      }
      await load();
    });

  if (api.runtime?.onMessage && typeof api.runtime.onMessage.addListener === "function") {
    api.runtime.onMessage.addListener((msg) => {
      if (msg && msg.type === "state_updated" && msg.state) {
        render(msg.state);
      }
    });
  }

  return { load, render, setControlsDisabled };
}

if (typeof document !== "undefined") {
  const api = typeof browser !== "undefined" ? browser : chrome;
  createPopupController(document, api).load();
}
