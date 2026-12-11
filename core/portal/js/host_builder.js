// Interactive 3-step #host site builder on home.<pen>.
// Supports "On this computer" (short `~/hogman share` command, zero server key)
// and "On another computer" (optional Name/Port, minting a one-time server code
// ONLY on explicit CTA click, always keeping the setup code out of command argv
// via --link-stdin + a separate Copy code box, revoking ONLY the prior
// box-minted key on fresh generate, and collapsed browser setup URL fallback).

import { copyToClipboard, formatTimeLeft, formatTimestamp, showErrorIn } from './dom.js';
import {
  buildJoinCommands,
  buildLocalShareCommands,
  buildShareArgs,
  parseJoinHash,
} from './share_commands.js';

function shortPenLabel(zone) {
  const z = String(zone || '').trim().toLowerCase();
  if (!z) return '';
  const dot = z.indexOf('.');
  return dot > 0 ? z.slice(0, dot) : z;
}

export function createHostBuilderSection({
  doc,
  api,
  clipboard = globalThis.navigator?.clipboard,
  userAgent = globalThis.navigator?.userAgent || '',
  getMe = () => null,
  getIsWork = () => false,
  getCachedSites = () => [],
  onKeysChanged = null,
  setIntervalFn = (fn, ms) => setInterval(fn, ms),
  clearIntervalFn = id => clearInterval(id),
  now = () => Date.now(),
}) {
  const $ = id => doc.getElementById(id);
  const modeHintEl = $('host-mode-hint');
  const nameEl = $('host-name');
  const nameRowEl = $('host-name-row');
  const privateEl = $('host-private');
  const targetLabelEl = $('host-target-label');
  const targetEl = $('host-target');
  const noteEl = $('host-note');
  const noteLabelEl = $('host-note-label');
  const previewEl = $('host-preview');
  const nameErrEl = $('host-name-err');
  const targetErrEl = $('host-target-err');
  const noteErrEl = $('host-note-err');
  const step3TitleEl = $('host-step3-title');
  const remoteCtaEl = $('host-remote-cta');
  const getCmdBtn = $('host-get-cmd');
  const remoteCtaHintEl = $('host-remote-cta-hint');
  const cmdBoxEl = $('host-cmd-box');
  const cmdLeadEl = $('host-cmd-lead');
  const cmdEl = $('host-cmd');
  const copyBtn = $('host-copy');
  const freshCmdBtn = $('host-fresh-cmd');
  const copiedEl = $('host-copied');
  const linkExpiresEl = $('host-link-expires');
  const existingBoxEl = $('host-existing-box');
  const existingLeadEl = $('host-existing-lead');
  const existingCmdEl = $('host-existing-cmd');
  const copyExistingBtn = $('host-copy-existing');
  const stdinLinkWrapEl = $('host-stdin-link-wrap');
  const stdinLinkLeadEl = $('host-stdin-link-lead');
  const stdinLinkEl = $('host-stdin-link');
  const copyStdinLinkBtn = $('host-copy-stdin-link');
  const keyWarnEl = $('host-key-warn');
  const wizardTipEl = $('host-wizard-tip');
  const browserDetailsEl = $('host-browser-details');
  const shareLinkTextEl = $('host-share-link');
  const copyLinkBtn = $('host-copy-link');
  const remoteErrEl = $('host-remote-err');

  if (!nameEl || !targetEl || !cmdEl) {
    return { refresh() {}, notifyKeyCancelled() {}, syncPendingKeys() {}, destroy() {} };
  }

  let mode = 'local'; // 'local' | 'remote'
  let os = /Windows/.test(userAgent) ? 'win' : 'unix';
  let remoteLink = null; // { id, url, host, cleanLink, createdAt, expiresAt, mintedAt }
  let linkTimer = null;
  let minting = false;
  let currentCmd = '';
  let currentExistingCmd = '';
  let commandReady = false;
  let lastFieldsValid = false;
  let clearReason = ''; // '' | 'expired' | 'used'
  const touched = { name: false, target: false, note: false };

  const setFieldErr = (el, msg) => {
    if (!el) return;
    el.textContent = msg || '';
    el.hidden = !msg;
  };

  const updateSegs = (selector, attr, activeVal) => {
    doc.querySelectorAll(selector).forEach(btn => {
      const on = btn.dataset[attr] === activeVal;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', String(on));
    });
  };

  const updateLabelsAndPlaceholders = (me, isWork) => {
    const localBtn = doc.querySelector('#host-mode button[data-mode="local"]');
    const remoteBtn = doc.querySelector('#host-mode button[data-mode="remote"]');
    if (localBtn) {
      localBtn.textContent = isWork ? 'On this workstation' : 'On this computer';
    }
    if (remoteBtn) {
      remoteBtn.textContent = isWork
        ? 'On an on-site computer or server'
        : 'On another computer';
    }

    if (modeHintEl) {
      if (mode === 'local') {
        const devName = me && me.this_device && me.this_device.name ? ` (${me.this_device.name})` : '';
        modeHintEl.textContent = isWork
          ? `Runs directly from this workstation${devName} \u2014 already connected to this pen.`
          : `Runs directly from this computer${devName} \u2014 already connected to this pen.`;
      } else {
        modeHintEl.textContent = isWork
          ? 'For another computer or server on your network. It joins strictly as a bridge for this item \u2014 it cannot browse or manage the pen.'
          : 'For another computer or always-on server. It joins strictly to share this item \u2014 it cannot browse or manage your pen.';
      }
    }

    if (targetLabelEl) {
      if (mode === 'local') {
        targetLabelEl.textContent = isWork
          ? 'Port, LAN address, or folder on this workstation'
          : 'Port, local address, or folder on this computer';
      } else {
        targetLabelEl.textContent = isWork
          ? 'Port, LAN address, or folder on that computer'
          : 'Port, local address, or folder on that computer';
      }
    }

    nameEl.placeholder = isWork ? 'cooler-1' : 'media';
    const folderEx = os === 'win' ? 'C:\\Photos' : '~/Photos';
    targetEl.placeholder = isWork
      ? `http://192.168.1.40, 8080, or ${folderEx}`
      : `8096, http://192.168.1.40, or ${folderEx}`;
  };

  const findTakenSite = (cleanName, zone) => {
    if (!cleanName || !zone) return null;
    const fqdn = `${cleanName}.${zone}`.toLowerCase();
    const sites = getCachedSites() || [];
    for (const s of sites) {
      if (s && typeof s.name === 'string' && s.name.toLowerCase() === fqdn) {
        return s;
      }
    }
    return null;
  };

  const updateExpiryLabel = () => {
    if (!linkExpiresEl) return;
    if (!remoteLink || mode !== 'remote') {
      linkExpiresEl.hidden = true;
      linkExpiresEl.textContent = '';
      return;
    }
    const leftText = formatTimeLeft(remoteLink.expiresAt, now());
    if (!leftText) {
      linkExpiresEl.hidden = true;
      linkExpiresEl.textContent = '';
      return;
    }
    linkExpiresEl.hidden = false;
    linkExpiresEl.textContent = `Works once \u00b7 expires in ${leftText}`;
  };

  const stopTimer = () => {
    clearIntervalFn(linkTimer);
    linkTimer = null;
  };

  const clearRemoteLink = ({ reason = '' } = {}) => {
    remoteLink = null;
    clearReason = reason;
    currentCmd = '';
    currentExistingCmd = '';
    commandReady = false;
    stopTimer();
    if (cmdEl && mode === 'remote') cmdEl.textContent = '';
    if (existingCmdEl) existingCmdEl.textContent = '';
    if (shareLinkTextEl) shareLinkTextEl.textContent = '';
    if (stdinLinkEl) stdinLinkEl.textContent = '';
  };

  const ensureRemoteStillValid = () => {
    if (remoteLink && remoteLink.expiresAt <= now() / 1000) {
      clearRemoteLink({ reason: 'expired' });
      render();
      if (onKeysChanged) Promise.resolve(onKeysChanged()).catch(() => {});
      return false;
    }
    return true;
  };

  const render = () => {
    const me = getMe();
    const isWork = getIsWork();
    const zone = (me && me.zone) ? me.zone : '';
    const penShort = shortPenLabel(zone);
    const canGenerateLinks = !me || Boolean(me.devices);

    const remoteModeBtn = doc.querySelector('#host-mode button[data-mode="remote"]');
    if (remoteModeBtn) remoteModeBtn.hidden = !canGenerateLinks;
    if (!canGenerateLinks && mode === 'remote') {
      mode = 'local';
    }

    updateSegs('#host-mode button', 'mode', mode);
    updateSegs('#host-os button', 'os', os);
    updateLabelsAndPlaceholders(me, isWork);

    const privateName = Boolean(privateEl && privateEl.checked);
    const rawName = String(nameEl.value || '');
    const rawTarget = String(targetEl.value || '');
    const rawNote = String((noteEl && noteEl.value) || '');

    if (nameRowEl) nameRowEl.hidden = privateName;
    if (noteLabelEl) {
      noteLabelEl.textContent = privateName
        ? 'Portal label (recommended \u2014 stays inside the pen)'
        : 'Description (optional)';
    }

    const shareInput = { name: rawName, target: rawTarget, privateName, note: rawNote };
    const localBuilt = buildLocalShareCommands({ ...shareInput, pen: penShort });
    const remoteValidation = buildShareArgs({ ...shareInput, allowPlaceholders: true });
    const errors = mode === 'remote' ? { ...remoteValidation.errors } : { ...localBuilt.errors };

    const normalizedName = mode === 'remote'
      ? (remoteValidation.normalized && remoteValidation.normalized.name)
      : (localBuilt.normalized && localBuilt.normalized.name);
    if (!privateName && !errors.name && normalizedName) {
      const taken = findTakenSite(normalizedName, zone);
      if (taken) {
        errors.name = `"${normalizedName}" is already in use in this pen (run by ${taken.member}).`;
      }
    }

    if (previewEl) {
      const z = zone || 'your-pen';
      if (privateName) {
        previewEl.textContent = `Random address under .${z} (friendly label stays inside the pen).`;
      } else if (!errors.name && rawName.trim()) {
        previewEl.textContent = `Address: https://${rawName.trim().toLowerCase()}.${z}`;
      } else {
        previewEl.textContent = `Becomes https://<name>.${z}`;
      }
    }

    const showNameErr = !privateName && (touched.name || rawName.trim().length > 0) ? errors.name : '';
    const showTargetErr = (touched.target || rawTarget.trim().length > 0) ? errors.target : '';
    const showNoteErr = (touched.note || rawNote.trim().length > 0) ? errors.note : '';
    setFieldErr(nameErrEl, showNameErr);
    setFieldErr(targetErrEl, showTargetErr);
    setFieldErr(noteErrEl, showNoteErr);

    const fieldsValid = Object.keys(errors).length === 0;
    lastFieldsValid = fieldsValid;

    if (remoteLink && remoteLink.expiresAt <= now() / 1000) {
      clearRemoteLink({ reason: 'expired' });
    }
    const remoteActive = Boolean(remoteLink);

    if (mode === 'local') {
      if (step3TitleEl) {
        step3TitleEl.textContent = isWork
          ? '3. Run this command on this workstation'
          : '3. Run this command on this computer';
      }
      if (remoteCtaEl) remoteCtaEl.hidden = true;
      if (cmdBoxEl) cmdBoxEl.hidden = false;
      if (cmdLeadEl) cmdLeadEl.hidden = true;
      if (freshCmdBtn) freshCmdBtn.hidden = true;
      if (linkExpiresEl) linkExpiresEl.hidden = true;
      if (existingBoxEl) existingBoxEl.hidden = true;
      currentExistingCmd = '';
      if (stdinLinkWrapEl) stdinLinkWrapEl.hidden = true;
      if (browserDetailsEl) browserDetailsEl.hidden = true;
      if (keyWarnEl) keyWarnEl.hidden = true;
      if (wizardTipEl) {
        wizardTipEl.hidden = false;
        wizardTipEl.textContent = os === 'win'
          ? 'Tip: you can also run & "$env:USERPROFILE\\hogman.exe" share in PowerShell for an interactive walkthrough.'
          : 'Tip: you can also run ~/hogman share in a terminal for an interactive walkthrough.';
      }
      if (fieldsValid) {
        currentCmd = os === 'win' ? localBuilt.winCmd : localBuilt.unixCmd;
        commandReady = true;
        cmdEl.textContent = currentCmd;
      } else {
        currentCmd = '';
        commandReady = false;
        cmdEl.textContent = privateName
          ? 'Enter what to share above to build your command.'
          : 'Enter a name and what to share above to build your command.';
      }
    } else {
      if (wizardTipEl) wizardTipEl.hidden = true;
      if (!remoteActive) {
        if (step3TitleEl) step3TitleEl.textContent = '3. Generate a one-time setup code for that computer';
        if (remoteCtaEl) remoteCtaEl.hidden = false;
        if (cmdBoxEl) cmdBoxEl.hidden = true;
        if (getCmdBtn) getCmdBtn.disabled = minting || !fieldsValid;
        if (remoteCtaHintEl) {
          if (clearReason === 'used') {
            remoteCtaHintEl.textContent = 'That one-time setup code was used or cancelled. Click Generate setup code for a fresh one.';
          } else if (clearReason === 'expired') {
            remoteCtaHintEl.textContent = 'The previous setup code expired. Click Generate setup code for a fresh one.';
          } else if (fieldsValid) {
            const hasBlanks = (!privateName && !rawName.trim()) || !rawTarget.trim();
            if (hasBlanks) {
              remoteCtaHintEl.textContent = isWork
                ? 'Name and target are optional \u2014 generate a one-time bridge setup code now, or fill them in to pre-fill the command.'
                : 'Name and target are optional \u2014 generate a one-time setup code now, or fill them in to pre-fill the command.';
            } else {
              remoteCtaHintEl.textContent = isWork
                ? 'Creates a single-use bridge setup code for that computer only when you click.'
                : 'Creates a single-use setup code for that computer only when you click.';
            }
          } else {
            remoteCtaHintEl.textContent = 'Fix the highlighted fields above (or leave them blank) to generate a one-time setup code.';
          }
        }
        if (keyWarnEl) keyWarnEl.hidden = true;
        if (existingBoxEl) existingBoxEl.hidden = true;
        currentExistingCmd = '';
        if (stdinLinkWrapEl) stdinLinkWrapEl.hidden = true;
        if (browserDetailsEl) browserDetailsEl.hidden = true;
        currentCmd = '';
        commandReady = false;
      } else {
        if (step3TitleEl) step3TitleEl.textContent = '3. Run this command on that computer';
        if (remoteCtaEl) remoteCtaEl.hidden = true;
        if (cmdBoxEl) cmdBoxEl.hidden = false;
        if (freshCmdBtn) {
          freshCmdBtn.hidden = false;
          freshCmdBtn.disabled = minting;
        }
        // Setup codes are always kept out of CLI argv (--link-stdin).
        if (browserDetailsEl) browserDetailsEl.hidden = false;
        if (shareLinkTextEl) shareLinkTextEl.textContent = remoteLink.url;
        const setupCodeValue = remoteLink.shortJoin || remoteLink.cleanLink;
        if (stdinLinkEl) stdinLinkEl.textContent = setupCodeValue;
        if (stdinLinkLeadEl) {
          stdinLinkLeadEl.textContent = remoteLink.shortJoin
            ? (isWork
                ? 'When prompted, paste this one-time bridge setup code:'
                : 'When prompted, paste this one-time setup code:')
            : (isWork
                ? 'When prompted, paste this one-time bridge setup link:'
                : 'When prompted, paste this one-time setup link:');
        }
        if (stdinLinkWrapEl) stdinLinkWrapEl.hidden = false;
        if (cmdLeadEl) {
          cmdLeadEl.hidden = false;
          if (os === 'win') {
            cmdLeadEl.textContent = isWork
              ? 'Open PowerShell on your on-site computer and run (it will ask for the code below):'
              : 'Open PowerShell on your other computer and run (it will ask for the code below):';
          } else {
            cmdLeadEl.textContent = isWork
              ? 'Open Terminal on your on-site computer and run (it will ask for the code below):'
              : 'Open Terminal on your other computer and run (it will ask for the code below):';
          }
        }
        updateExpiryLabel();

        if (!fieldsValid) {
          currentCmd = '';
          currentExistingCmd = '';
          commandReady = false;
          cmdEl.textContent = 'Fix the highlighted fields above (or leave them blank) to build the command.';
          if (existingBoxEl) existingBoxEl.hidden = true;
        } else {
          const remoteBuilt = buildJoinCommands({
            host: remoteLink.host,
            cleanLink: remoteLink.cleanLink,
            forShare: true,
            isWork,
            share: shareInput,
            allowPlaceholders: true,
          });
          if (remoteBuilt.ok) {
            currentCmd = os === 'win' ? remoteBuilt.winExistingCmd : remoteBuilt.existingCmd;
            currentExistingCmd = (os === 'win' ? remoteBuilt.winStartStdinCmd : remoteBuilt.startStdinCmd) || '';
            commandReady = true;
            cmdEl.textContent = currentCmd;
            if (existingBoxEl) {
              existingBoxEl.hidden = !currentExistingCmd;
              if (existingLeadEl) {
                existingLeadEl.textContent = 'Need to install Hogman on that computer first? (paste the setup link from below when prompted)';
              }
              if (existingCmdEl) existingCmdEl.textContent = currentExistingCmd;
              if (copyExistingBtn) copyExistingBtn.textContent = 'Copy install command';
            }
          } else {
            currentCmd = '';
            currentExistingCmd = '';
            commandReady = false;
            cmdEl.textContent = 'Fix the highlighted fields above to build the command.';
            if (existingBoxEl) existingBoxEl.hidden = true;
          }
        }
        if (keyWarnEl) {
          const expDate = formatTimestamp(remoteLink.expiresAt);
          const kindLabel = isWork ? 'bridge setup' : 'setup';
          keyWarnEl.textContent = `One-time ${kindLabel} code \u2014 treat the code above like a password and don't share it. Works once (expires ${expDate}).`;
          keyWarnEl.hidden = false;
        }
      }
    }

    if (copyBtn) copyBtn.disabled = minting || !commandReady;
    if (copiedEl) copiedEl.textContent = '';
  };

  async function mintRemoteKey({ revokePrevious = false } = {}) {
    if (minting) return;
    if (!revokePrevious && !lastFieldsValid) return;
    if (remoteErrEl) remoteErrEl.hidden = true;
    minting = true;
    clearReason = '';
    if (getCmdBtn) getCmdBtn.disabled = true;
    if (freshCmdBtn) freshCmdBtn.disabled = true;
    if (copyBtn) copyBtn.disabled = true;

    const prevId = revokePrevious && remoteLink && remoteLink.id ? remoteLink.id : null;
    let keysMutated = false;

    try {
      if (prevId != null) {
        try {
          await api('DELETE', '/device-keys/' + prevId);
          keysMutated = true;
        } catch (e) {
          if (!e || e.status !== 404) {
            throw e;
          }
          keysMutated = true;
        }
        clearRemoteLink();
      }

      const r = await api('POST', '/devices', { kind: 'server' });
      keysMutated = true;
      const parsedURL = new URL(r.join_link);
      const parsed = parseJoinHash(parsedURL.hash, parsedURL.host);
      if (
        parsedURL.protocol !== 'https:' ||
        parsedURL.pathname !== '/join' ||
        parsedURL.username ||
        parsedURL.password ||
        !parsed.ok ||
        !parsed.forShare
      ) {
        throw new Error('Server returned an unexpected server setup link.');
      }
      remoteLink = {
        id: r.id ?? null,
        url: parsed.cleanLink,
        host: parsedURL.host,
        cleanLink: parsed.cleanLink,
        shortJoin: parsed.shortJoin || r.short_join || '',
        createdAt: r.created_at ?? null,
        expiresAt: r.expires_at,
        mintedAt: now(),
      };
      if (copyLinkBtn) {
        copyLinkBtn.textContent = 'Copy setup link';
        copyLinkBtn.onclick = () => {
          if (!ensureRemoteStillValid() || !remoteLink) return;
          return copyToClipboard(remoteLink.cleanLink, copyLinkBtn, clipboard);
        };
      }
      if (copyStdinLinkBtn) {
        copyStdinLinkBtn.textContent = remoteLink.shortJoin ? 'Copy setup code' : 'Copy setup link';
        copyStdinLinkBtn.onclick = () => {
          if (!ensureRemoteStillValid() || !remoteLink) return;
          return copyToClipboard(remoteLink.shortJoin || remoteLink.cleanLink, copyStdinLinkBtn, clipboard);
        };
      }
      stopTimer();
      const tick = () => {
        if (!remoteLink) {
          stopTimer();
          return;
        }
        if (remoteLink.expiresAt <= now() / 1000) {
          clearRemoteLink({ reason: 'expired' });
          render();
          if (onKeysChanged) Promise.resolve(onKeysChanged()).catch(() => {});
          return;
        }
        updateExpiryLabel();
      };
      linkTimer = setIntervalFn(tick, 15000);
    } catch (e) {
      if (remoteErrEl) showErrorIn(doc, 'host-remote-err', e);
    } finally {
      minting = false;
      render();
      if (keysMutated && onKeysChanged) {
        await Promise.resolve(onKeysChanged()).catch(() => {});
      }
    }
  }

  doc.querySelectorAll('#host-mode button').forEach(btn => {
    btn.onclick = () => {
      mode = btn.dataset.mode === 'remote' ? 'remote' : 'local';
      render();
    };
  });

  doc.querySelectorAll('#host-os button').forEach(btn => {
    btn.onclick = () => {
      os = btn.dataset.os === 'win' ? 'win' : 'unix';
      render();
    };
  });

  nameEl.oninput = () => { touched.name = true; render(); };
  targetEl.oninput = () => { touched.target = true; render(); };
  if (privateEl) privateEl.onchange = () => { render(); };
  if (noteEl) noteEl.oninput = () => { touched.note = true; render(); };

  doc.querySelectorAll('#host-presets button').forEach(btn => {
    btn.onclick = () => {
      const preset = btn.dataset.preset;
      if (preset === 'media') {
        targetEl.value = '8096';
      } else if (preset === 'port') {
        targetEl.value = '8080';
      } else if (preset === 'folder') {
        targetEl.value = os === 'win' ? 'C:\\Photos' : '~/Photos';
      } else if (preset === 'lan') {
        targetEl.value = 'http://192.168.1.40';
      }
      touched.target = true;
      render();
    };
  });

  if (copyBtn) {
    copyBtn.onclick = async () => {
      if (mode === 'remote' && !ensureRemoteStillValid()) return;
      if (!commandReady || !currentCmd) return;
      const ok = await copyToClipboard(currentCmd, copyBtn, clipboard, { doc });
      if (copiedEl) copiedEl.textContent = ok ? 'Copied.' : 'Copy failed \u2014 select the command above.';
    };
  }

  if (copyExistingBtn) {
    copyExistingBtn.onclick = () => {
      if (mode === 'remote' && !ensureRemoteStillValid()) return;
      if (!currentExistingCmd) return;
      return copyToClipboard(currentExistingCmd, copyExistingBtn, clipboard);
    };
  }

  if (getCmdBtn) {
    getCmdBtn.onclick = () => mintRemoteKey({ revokePrevious: false });
  }

  if (freshCmdBtn) {
    freshCmdBtn.onclick = () => mintRemoteKey({ revokePrevious: true });
  }

  render();
  return {
    refresh: render,
    destroy: stopTimer,
    notifyKeyCancelled(id) {
      if (remoteLink && remoteLink.id != null && remoteLink.id === id) {
        clearRemoteLink({ reason: 'used' });
        render();
      }
    },
    syncPendingKeys(pendingKeys, { fetchedAt = null } = {}) {
      if (minting || !remoteLink || remoteLink.id == null || !Array.isArray(pendingKeys)) return;
      if (fetchedAt != null && remoteLink.mintedAt != null && fetchedAt < remoteLink.mintedAt) {
        return;
      }
      const stillOpen = pendingKeys.some(k => k && k.id === remoteLink.id);
      if (!stillOpen) {
        clearRemoteLink({ reason: 'used' });
        render();
      }
    },
  };
}
