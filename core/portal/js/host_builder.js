// Interactive #host builder on home.<pen>.
// Supports:
// - "On this computer" (short `~/hogman share` command, zero server key)
// - "Connect a machine" (minting a one-time server code ONLY on explicit CTA
//   click, displaying `hogman connect` / `--no-console` with hidden-prompt
//   input and zero secrets in argv, never piping codes through start.sh /
//   start.ps1, Option A Pen Lock + `hogman lock connect-code` guidance,
//   collapsible one-off CLI/container `hogman share` option, revoking ONLY the
//   prior box-minted key on fresh generate, and collapsed browser fallback).

import {
  buildConnectCommands,
  formatConnectPenLockNote,
} from './connect_commands.js';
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
  const stepFieldsEl = $('host-step-fields');
  const step2TitleEl = $('host-step2-title');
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
  const penlockNoteEl = $('host-penlock-note');
  const installNoteEl = $('host-install-note');
  const keyWarnEl = $('host-key-warn');
  const wizardTipEl = $('host-wizard-tip');
  const cliShareDetailsEl = $('host-cli-share-details');
  const cliShareCmdEl = $('host-cli-share-cmd');
  const copyCliShareBtn = $('host-copy-cli-share');
  const cliCustomizeBtn = $('host-cli-customize');
  const browserDetailsEl = $('host-browser-details');
  const shareLinkTextEl = $('host-share-link');
  const copyLinkBtn = $('host-copy-link');
  const remoteErrEl = $('host-remote-err');

  if (!nameEl || !targetEl || !cmdEl) {
    return {
      refresh() {},
      setMode() {},
      getMode: () => 'local',
      notifyKeyCancelled() {},
      syncPendingKeys() {},
      destroy() {},
    };
  }

  let mode = 'local'; // 'local' | 'remote' (remote = Connect a machine)
  let os = /Windows/.test(userAgent) ? 'win' : 'unix';
  let cliCustomize = false;
  let remoteLink = null; // { id, url, host, cleanLink, shortJoin, createdAt, expiresAt, mintedAt }
  let linkTimer = null;
  let minting = false;
  let currentCmd = '';
  let currentExistingCmd = '';
  let currentCliShareCmd = '';
  let commandReady = false;
  let cliShareReady = false;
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
        ? 'Connect an on-site machine'
        : 'Connect a machine';
    }

    if (modeHintEl) {
      if (mode === 'local') {
        const devName = me && me.this_device && me.this_device.name ? ` (${me.this_device.name})` : '';
        modeHintEl.textContent = isWork
          ? `Runs directly from this workstation${devName} \u2014 already connected to this pen.`
          : `Runs directly from this computer${devName} \u2014 already connected to this pen.`;
      } else {
        modeHintEl.textContent = isWork
          ? 'Host internal web apps or LAN bridges from an on-site server or always-on computer \u2014 run one initial terminal/SSH command, then manage everything on that box from your browser.'
          : 'Host apps or folders from a home server or always-on computer \u2014 run one initial terminal/SSH command, then manage and share everything on that box from your browser.';
      }
    }

    if (targetLabelEl) {
      if (mode === 'local') {
        targetLabelEl.textContent = isWork
          ? 'Port, LAN address, or folder on this workstation'
          : 'Port, local address, or folder on this computer';
      } else {
        targetLabelEl.textContent = isWork
          ? 'Port, LAN address, or folder on that machine'
          : 'Port, local address, or folder on that machine';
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
    cliCustomize = false;
    currentCmd = '';
    currentExistingCmd = '';
    currentCliShareCmd = '';
    commandReady = false;
    cliShareReady = false;
    stopTimer();
    if (cmdEl && mode === 'remote') cmdEl.textContent = '';
    if (existingCmdEl) existingCmdEl.textContent = '';
    if (cliShareCmdEl) cliShareCmdEl.textContent = '';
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
      cliCustomize = false;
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

    const fieldsVisible = mode === 'local' || cliCustomize;
    if (stepFieldsEl) stepFieldsEl.hidden = !fieldsVisible;
    if (step2TitleEl) {
      step2TitleEl.textContent = mode === 'local'
        ? '2. What do you want to share?'
        : 'Optional: pre-fill one-off CLI share fields';
    }

    const showNameErr = fieldsVisible && !privateName && (touched.name || rawName.trim().length > 0) ? errors.name : '';
    const showTargetErr = fieldsVisible && (touched.target || rawTarget.trim().length > 0) ? errors.target : '';
    const showNoteErr = fieldsVisible && (touched.note || rawNote.trim().length > 0) ? errors.note : '';
    setFieldErr(nameErrEl, showNameErr);
    setFieldErr(targetErrEl, showTargetErr);
    setFieldErr(noteErrEl, showNoteErr);

    const fieldsValid = Object.keys(errors).length === 0;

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
      currentCliShareCmd = '';
      cliShareReady = false;
      if (stdinLinkWrapEl) stdinLinkWrapEl.hidden = true;
      if (penlockNoteEl) penlockNoteEl.hidden = true;
      if (installNoteEl) installNoteEl.hidden = true;
      if (cliShareDetailsEl) cliShareDetailsEl.hidden = true;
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
      if (penlockNoteEl) {
        penlockNoteEl.textContent = formatConnectPenLockNote(os);
        penlockNoteEl.hidden = false;
      }
      if (!remoteActive) {
        if (step3TitleEl) step3TitleEl.textContent = '2. Connect that machine';
        if (remoteCtaEl) remoteCtaEl.hidden = false;
        if (cmdBoxEl) cmdBoxEl.hidden = true;
        if (getCmdBtn) getCmdBtn.disabled = minting;
        if (remoteCtaHintEl) {
          if (clearReason === 'used') {
            remoteCtaHintEl.textContent = 'That one-time setup code was used or cancelled. Click Generate setup code for a fresh one.';
          } else if (clearReason === 'expired') {
            remoteCtaHintEl.textContent = 'The previous setup code expired. Click Generate setup code for a fresh one.';
          } else {
            remoteCtaHintEl.textContent = isWork
              ? 'For unlocked pens (shares-only) or one-off CLI shares, generate a single-use server setup code here. You will paste it at a hidden prompt \u2014 never in command arguments.'
              : 'For unlocked pens (shares-only) or one-off CLI shares, generate a single-use server setup code here. You will paste it at a hidden prompt on the machine \u2014 never in command arguments.';
          }
        }
        if (installNoteEl) installNoteEl.hidden = true;
        if (keyWarnEl) keyWarnEl.hidden = true;
        if (existingBoxEl) existingBoxEl.hidden = true;
        if (stdinLinkWrapEl) stdinLinkWrapEl.hidden = true;
        if (cliShareDetailsEl) cliShareDetailsEl.hidden = true;
        if (browserDetailsEl) browserDetailsEl.hidden = true;
        currentCmd = '';
        currentExistingCmd = '';
        currentCliShareCmd = '';
        commandReady = false;
        cliShareReady = false;
      } else {
        if (step3TitleEl) step3TitleEl.textContent = '2. Run this command on that machine';
        if (remoteCtaEl) remoteCtaEl.hidden = true;
        if (cmdBoxEl) cmdBoxEl.hidden = false;
        if (freshCmdBtn) {
          freshCmdBtn.hidden = false;
          freshCmdBtn.disabled = minting;
        }

        // Portal-minted server setup codes are unlocked `s=` codes (no genesis_aum_hash),
        // so lead with `hogman connect --no-console` (shares-only) so the first command
        // copied with a portal setup code succeeds immediately. Keep `hogman connect`
        // clearly paired with `hogman lock connect-code` for Pen Lock remote console.
        const connectBuilt = buildConnectCommands({ host: remoteLink.host });
        currentCmd = os === 'win' ? connectBuilt.winPortalCmd : connectBuilt.unixPortalCmd;
        currentExistingCmd = os === 'win' ? connectBuilt.winCmd : connectBuilt.unixCmd;
        commandReady = true;
        cmdEl.textContent = currentCmd;

        if (cmdLeadEl) {
          cmdLeadEl.hidden = false;
          if (os === 'win') {
            cmdLeadEl.textContent = isWork
              ? 'Shares-only (portal setup code): open PowerShell on your on-site machine and run once (it will ask for the setup code below with hidden input):'
              : 'Shares-only (portal setup code): open PowerShell on that machine and run once (it will ask for the setup code below with hidden input):';
          } else {
            cmdLeadEl.textContent = isWork
              ? 'Shares-only (portal setup code): open Terminal (or SSH) on your on-site machine and run once (it will ask for the setup code below with hidden input):'
              : 'Shares-only (portal setup code): open Terminal (or SSH) on that machine and run once (it will ask for the setup code below with hidden input):';
          }
        }

        const setupCodeValue = remoteLink.shortJoin || remoteLink.cleanLink;
        if (stdinLinkEl) stdinLinkEl.textContent = setupCodeValue;
        if (stdinLinkLeadEl) {
          stdinLinkLeadEl.textContent = remoteLink.shortJoin
            ? 'When prompted, paste this one-time portal setup code for shares-only or one-off CLI shares (input stays hidden):'
            : 'When prompted, paste this one-time portal setup link for shares-only or one-off CLI shares (input stays hidden):';
        }
        if (stdinLinkWrapEl) stdinLinkWrapEl.hidden = false;

        if (existingBoxEl) {
          existingBoxEl.hidden = !currentExistingCmd;
          if (existingLeadEl) {
            existingLeadEl.textContent = os === 'win'
              ? 'Using a Pen Lock genesis-pinned code from hogman.exe lock connect-code (enables remote browser console)?'
              : 'Using a Pen Lock genesis-pinned code from ~/hogman lock connect-code (enables remote browser console)?';
          }
          if (existingCmdEl) existingCmdEl.textContent = currentExistingCmd;
          if (copyExistingBtn) copyExistingBtn.textContent = 'Copy Pen Lock connect command';
        }

        if (installNoteEl) {
          installNoteEl.textContent = connectBuilt.installNote;
          installNoteEl.hidden = false;
        }

        // Keep existing CLI `hogman share` option cleanly accessible inside a collapsible
        // section for one-off shares / containers without cluttering Connect a Machine.
        if (cliShareDetailsEl) {
          cliShareDetailsEl.hidden = false;
          if (cliCustomizeBtn) {
            cliCustomizeBtn.textContent = cliCustomize ? 'Hide name & target fields' : 'Pre-fill name & target';
          }
          const cliShareInput = cliCustomize
            ? shareInput
            : { name: '', target: '', privateName: false, note: '' };
          const cliShareErrors = cliCustomize ? errors : {};
          if (Object.keys(cliShareErrors).length > 0) {
            currentCliShareCmd = '';
            cliShareReady = false;
            if (cliShareCmdEl) {
              cliShareCmdEl.textContent = 'Fix the highlighted fields above (or leave them blank) to build the CLI share command.';
            }
          } else {
            const remoteShareBuilt = buildJoinCommands({
              host: remoteLink.host,
              cleanLink: remoteLink.cleanLink,
              forShare: true,
              isWork,
              share: cliShareInput,
              allowPlaceholders: true,
            });
            if (remoteShareBuilt.ok) {
              currentCliShareCmd = os === 'win' ? remoteShareBuilt.winExistingCmd : remoteShareBuilt.existingCmd;
              cliShareReady = true;
              if (cliShareCmdEl) cliShareCmdEl.textContent = currentCliShareCmd;
            } else {
              currentCliShareCmd = '';
              cliShareReady = false;
              if (cliShareCmdEl) cliShareCmdEl.textContent = 'Fix the highlighted fields above to build the CLI share command.';
            }
          }
          if (copyCliShareBtn) copyCliShareBtn.disabled = minting || !cliShareReady;
        }

        if (browserDetailsEl) browserDetailsEl.hidden = false;
        if (shareLinkTextEl) shareLinkTextEl.textContent = remoteLink.cleanLink;

        if (keyWarnEl) {
          const expDate = formatTimestamp(remoteLink.expiresAt);
          const kindLabel = isWork ? 'machine setup' : 'setup';
          keyWarnEl.textContent = `One-time ${kindLabel} code \u2014 treat the code above like a password and don't share it. Works once (expires ${expDate}).`;
          keyWarnEl.hidden = false;
        }

        updateExpiryLabel();
      }
    }

    if (copyBtn) copyBtn.disabled = minting || !commandReady;
    if (copiedEl) copiedEl.textContent = '';
  };

  async function mintRemoteKey({ revokePrevious = false } = {}) {
    if (minting) return;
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

  function setMode(nextMode) {
    mode = nextMode === 'remote' ? 'remote' : 'local';
    if (mode !== 'remote') cliCustomize = false;
    render();
  }

  doc.querySelectorAll('#host-mode button').forEach(btn => {
    btn.onclick = () => {
      setMode(btn.dataset.mode === 'remote' ? 'remote' : 'local');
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

  if (copyCliShareBtn) {
    copyCliShareBtn.onclick = () => {
      if (mode === 'remote' && !ensureRemoteStillValid()) return;
      if (!cliShareReady || !currentCliShareCmd) return;
      return copyToClipboard(currentCliShareCmd, copyCliShareBtn, clipboard);
    };
  }

  if (cliCustomizeBtn) {
    cliCustomizeBtn.onclick = () => {
      cliCustomize = !cliCustomize;
      render();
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
    setMode,
    getMode: () => mode,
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
