import {
  HOST_PERMISSION_ORIGINS,
  OPTIONAL_ALL_URLS_ORIGIN,
  OPTIONAL_PRIVACY_PERMISSION,
  POPUP_INLINE_SHARE_LIMIT,
  STORAGE_KEYS,
} from "./constants.js";
import { shouldWarnMultiPenPrePsl } from "./pac.js";
import {
  buildPenHomeHref,
  describePenDetail,
  formatExitTrustDisclosure,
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
  let localExitNotice = "";

  async function sendMessage(msg) {
    try {
      return (await api.runtime.sendMessage(msg)) || {};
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
      "#pen-list input[type=checkbox], #exit-list button, #refresh, #pause, #override-btn, #restore-os-proxy-btn, #perm-btn, #exit-turn-off-btn, #exit-unenforceable-off-btn, #exit-perm-btn, #exit-perm-off-btn",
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

  async function requestExitPermissions(browserName) {
    if (!api.permissions || typeof api.permissions.request !== "function") {
      return true;
    }
    if (browserName === "firefox") {
      let granted = false;
      try {
        granted = Boolean(
          await api.permissions.request({
            origins: [OPTIONAL_ALL_URLS_ORIGIN],
            permissions: [OPTIONAL_PRIVACY_PERMISSION],
          }),
        );
      } catch (_) {
        granted = false;
      }
      if (!granted) {
        try {
          granted = Boolean(
            await api.permissions.request({
              origins: [OPTIONAL_ALL_URLS_ORIGIN],
            }),
          );
        } catch (_) {
          granted = false;
        }
      }
      if (!granted && typeof api.permissions.contains === "function") {
        try {
          granted = Boolean(
            await api.permissions.contains({ origins: [OPTIONAL_ALL_URLS_ORIGIN] }),
          );
        } catch (_) {
          granted = false;
        }
      }
      return granted;
    }
    // Chrome/Chromium: best-effort optional "privacy" permission for WebRTC protection.
    try {
      await api.permissions.request({ permissions: [OPTIONAL_PRIVACY_PERMISSION] });
    } catch (_) {
      // Declining privacy must not block enabling the exit; scope note discloses WebRTC.
    }
    return true;
  }

  async function disableActiveExit() {
    localExitNotice = "";
    const resp = await sendMessage({ type: "setActiveExit", exit: null });
    if (resp && resp.state) render(resp.state);
    else await load();
  }

  function renderExitSection(st) {
    const exitSection = getOptionalById("exit-section");
    const exitList = getOptionalById("exit-list");
    const exitStatusPill = getOptionalById("exit-status-pill");
    const exitTrustNote = getOptionalById("exit-trust-note");
    const exitScopeNote = getOptionalById("exit-scope-note");
    const exitOfflineRow = getOptionalById("exit-offline-row");
    const exitUnenforceableRow = getOptionalById("exit-unenforceable-row");
    const exitUnenforceableText = getOptionalById("exit-unenforceable-text");
    const exitPermRow = getOptionalById("exit-perm-row");
    const exitErrorRow = getOptionalById("exit-error-row");

    const exits = Array.isArray(st.exits) ? st.exits : [];
    const activeExit = st.activeExit || null;
    const activeStatus = st.activeExitStatus || (activeExit ? "offline" : "off");

    if (exitOfflineRow) {
      exitOfflineRow.hidden = activeStatus !== "offline";
    }
    if (exitUnenforceableRow) {
      if (activeStatus === "unenforceable") {
        exitUnenforceableRow.hidden = false;
        if (exitUnenforceableText) {
          exitUnenforceableText.textContent =
            st.conflict === "policy"
              ? "Browser Exit is not active — an organization policy locks browser proxy settings. Your traffic is not going through the exit and is not blocked."
              : "Browser Exit is not active — another extension controls browser proxy settings. Your traffic is not going through the exit and is not blocked.";
        }
      } else {
        exitUnenforceableRow.hidden = true;
      }
    }
    if (exitPermRow) {
      exitPermRow.hidden = !(st.browser === "firefox" && st.missingExitHostPermission);
    }
    if (exitErrorRow) {
      const errMsg = localExitNotice || st.exitError || "";
      exitErrorRow.textContent = errMsg;
      exitErrorRow.hidden = !errMsg;
    }

    const showSection = exits.length > 0 || Boolean(activeExit);
    if (!exitSection) return;
    exitSection.hidden = !showSection;
    if (!showSection) {
      if (exitList) exitList.textContent = "";
      return;
    }

    if (exitStatusPill) {
      if (activeStatus === "active") {
        exitStatusPill.className = "pill exit-active";
        exitStatusPill.textContent = "exit on";
      } else if (activeStatus === "unenforceable") {
        exitStatusPill.className = "pill exit-unenforceable";
        exitStatusPill.textContent = "not protected";
      } else if (activeStatus === "offline") {
        exitStatusPill.className = "pill exit-offline";
        exitStatusPill.textContent = "blocked";
      } else {
        exitStatusPill.className = "pill off";
        exitStatusPill.textContent = "off";
      }
    }

    if (exitList) {
      exitList.textContent = "";

      // 1. Off (Direct) option
      const offBtn = doc.createElement("button");
      offBtn.type = "button";
      offBtn.className = activeExit ? "exit-option" : "exit-option selected";
      offBtn.setAttribute("role", "radio");
      offBtn.setAttribute("aria-checked", activeExit ? "false" : "true");

      const offDot = doc.createElement("span");
      offDot.className = "exit-dot off";
      offBtn.appendChild(offDot);

      const offLabel = doc.createElement("span");
      offLabel.className = "exit-label";
      offLabel.textContent = "Off (Direct)";
      offBtn.appendChild(offLabel);

      offBtn.onclick = () => withDisabledControls(disableActiveExit);
      exitList.appendChild(offBtn);

      // 2. Available exits from native-host snapshot
      for (const ex of exits) {
        const isSelected = Boolean(activeExit && activeExit.pen === ex.pen && activeExit.name === ex.name);
        const btn = doc.createElement("button");
        btn.type = "button";
        btn.className = isSelected ? "exit-option selected" : "exit-option";
        btn.setAttribute("role", "radio");
        btn.setAttribute("aria-checked", isSelected ? "true" : "false");

        const dot = doc.createElement("span");
        dot.className = ex.up ? "exit-dot up" : "exit-dot down";
        btn.appendChild(dot);

        const textWrap = doc.createElement("span");
        textWrap.className = "exit-option-text";

        const label = doc.createElement("span");
        label.className = "exit-label";
        label.textContent = `${ex.pen} / ${ex.name} (:${ex.port})`;
        textWrap.appendChild(label);

        if (ex.provider) {
          const prov = doc.createElement("span");
          prov.className = "exit-provider";
          prov.textContent = ex.provider;
          textWrap.appendChild(prov);
        }

        btn.appendChild(textWrap);

        btn.onclick = () =>
          withDisabledControls(async () => {
            localExitNotice = "";
            // Request optional permissions synchronously at click start to preserve user gesture.
            const browserName = (currentState && currentState.browser) || st.browser;
            const permOk = await requestExitPermissions(browserName);
            if (!permOk) {
              localExitNotice = "All-sites permission is required to use a Browser Exit in Firefox.";
              if (currentState) render(currentState);
              return;
            }
            const resp = await sendMessage({
              type: "setActiveExit",
              exit: { pen: ex.pen, name: ex.name },
            });
            if (resp && resp.state) render(resp.state);
            else await load();
          });
        exitList.appendChild(btn);
      }
    }

    if (exitTrustNote) {
      let targetEntry = st.activeExitEntry || null;
      if (!targetEntry && activeExit) {
        targetEntry =
          exits.find((e) => e.pen === activeExit.pen && e.name === activeExit.name) || null;
      }
      if (!targetEntry && !activeExit && exits.length > 0) {
        targetEntry = exits[0];
      }
      if (targetEntry || activeExit) {
        exitTrustNote.textContent = formatExitTrustDisclosure(targetEntry, activeExit);
        exitTrustNote.hidden = false;
      } else {
        exitTrustNote.textContent = "";
        exitTrustNote.hidden = true;
      }
    }

    if (exitScopeNote) {
      const base = "Routes browser HTTP/HTTPS + DNS only (not terminal/OS apps).";
      exitScopeNote.textContent =
        activeExit && !st.webrtcProtected
          ? `${base} WebRTC may reveal your real IP.`
          : base;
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

    renderExitSection(st);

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
          const resp = await sendMessage({
            type: "setZoneEnabled",
            zone: e.zone,
            enabled: Boolean(toggle.checked),
          });
          if (resp && resp.state) render(resp.state);
          else await load();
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

  const exitTurnOffBtn = getOptionalById("exit-turn-off-btn");
  if (exitTurnOffBtn) {
    exitTurnOffBtn.onclick = () => withDisabledControls(disableActiveExit);
  }

  const exitUnenforceableOffBtn = getOptionalById("exit-unenforceable-off-btn");
  if (exitUnenforceableOffBtn) {
    exitUnenforceableOffBtn.onclick = () => withDisabledControls(disableActiveExit);
  }

  const exitPermOffBtn = getOptionalById("exit-perm-off-btn");
  if (exitPermOffBtn) {
    exitPermOffBtn.onclick = () => withDisabledControls(disableActiveExit);
  }

  const exitPermBtn = getOptionalById("exit-perm-btn");
  if (exitPermBtn) {
    exitPermBtn.onclick = () =>
      withDisabledControls(async () => {
        localExitNotice = "";
        await requestExitPermissions("firefox");
        await load();
      });
  }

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
