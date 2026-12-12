// Interactive #host builder on home.<pen>.
// Supports:
// - "On this computer" (short `~/hogman share` command, zero server key)
// - "Connect a machine" (plain-English 3-step Pen Lock flow:
//   Step 1: `hogman connect-code --pen <pen>` on THIS computer (browser OS),
//   Step 2: direct binary downloads + `hogman connect` on the TARGET machine (OS toggle),
//   Step 3: interactive 6-digit verification via `hogman approve` + `hogman approve-site`).

import { buildConnectFlow } from './connect_commands.js';
import { copyToClipboard } from './dom.js';
import { buildLocalShareCommands } from './share_commands.js';

function shortPenLabel(zone) {
  const z = String(zone || '').trim().toLowerCase();
  if (!z) return '';
  const dot = z.indexOf('.');
  return dot > 0 ? z.slice(0, dot) : z;
}

export function createHostBuilderSection({
  doc,
  clipboard = globalThis.navigator?.clipboard,
  userAgent = globalThis.navigator?.userAgent || '',
  getMe = () => null,
  getIsWork = () => false,
  getCachedSites = () => [],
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
  const connectFlowEl = $('host-connect-flow');
  const penlockNoteEl = $('host-penlock-note');
  const step1CmdEl = $('host-step1-cmd');
  const step1CopyBtn = $('host-step1-copy');
  const step1CopiedEl = $('host-step1-copied');
  const step1HintEl = $('host-step1-hint');
  const step2CardTitleEl = $('host-step2-card-title');
  const dlBoxEl = $('host-dl-box');
  const installLeadEl = $('host-install-lead');
  const installCmdEl = $('host-install-cmd');
  const installCopyBtn = $('host-install-copy');
  const installCopiedEl = $('host-install-copied');
  const dlLinksEl = $('host-dl-links');
  const dlHintEl = $('host-dl-hint');
  const step2CmdEl = $('host-step2-cmd');
  const step2CopyBtn = $('host-step2-copy');
  const step2CopiedEl = $('host-step2-copied');
  const step2HintEl = $('host-step2-hint');
  const step3NoteEl = $('host-step3-note');
  const cmdBoxEl = $('host-cmd-box');
  const cmdEl = $('host-cmd');
  const copyBtn = $('host-copy');
  const copiedEl = $('host-copied');
  const wizardTipEl = $('host-wizard-tip');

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

  const localOS = /Windows/.test(userAgent) ? 'win' : 'unix';
  let mode = 'local'; // 'local' | 'remote' (remote = Connect a machine)
  let os = localOS; // Target machine OS when mode === 'remote'; local OS when mode === 'local'
  let currentCmd = '';
  let currentStep1Cmd = '';
  let currentInstallCmd = '';
  let currentStep2Cmd = '';
  let commandReady = false;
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
        ? 'On another machine'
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
          ? 'Connect an always-on computer once so you can manage its internal web apps and LAN bridges from your browser. Choose the OS of the machine you are connecting above.'
          : 'Connect an always-on computer once so you can manage and share its apps and folders from your browser. Choose the OS of the machine you are connecting above.';
      }
    }

    if (targetLabelEl) {
      targetLabelEl.textContent = isWork
        ? 'Port, LAN address, or folder on this workstation'
        : 'Port, local address, or folder on this computer';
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

  const renderDownloads = (downloads, installCmd) => {
    if (!dlBoxEl || !dlLinksEl) return;
    if (!downloads || !downloads.ok) {
      dlBoxEl.hidden = true;
      currentInstallCmd = '';
      return;
    }
    currentInstallCmd = installCmd || '';
    if (installLeadEl) {
      installLeadEl.textContent = os === 'win'
        ? 'Need Hogman on that machine? Install from PowerShell:'
        : 'Need Hogman on that machine? Install from Terminal / SSH:';
    }
    if (installCmdEl) {
      installCmdEl.textContent = currentInstallCmd;
      installCmdEl.hidden = !currentInstallCmd;
    }
    if (installCopyBtn) {
      installCopyBtn.hidden = !currentInstallCmd;
      installCopyBtn.disabled = !currentInstallCmd;
    }
    const nodes = downloads.items.map(item => {
      const a = doc.createElement('a');
      a.className = 'dl-chip';
      a.setAttribute('href', item.url);
      a.setAttribute('download', item.downloadAs);
      a.textContent = item.label;
      return a;
    });
    const sums = doc.createElement('a');
    sums.className = 'dl-chip dl-chip-muted';
    sums.setAttribute('href', downloads.sumsUrl);
    sums.setAttribute('target', '_blank');
    sums.setAttribute('rel', 'noopener noreferrer');
    sums.textContent = 'SHA256SUMS';
    nodes.push(sums);
    dlLinksEl.replaceChildren(...nodes);
    if (dlHintEl) {
      dlHintEl.textContent = os === 'win'
        ? 'Save hogman.exe in your user folder on that Windows machine (or copy it into a VM).'
        : 'Save hogman on that machine (or copy it into a VM) and run chmod +x hogman.';
    }
    dlBoxEl.hidden = false;
  };

  const render = () => {
    const me = getMe();
    const isWork = getIsWork();
    const zone = (me && me.zone) ? me.zone : '';
    const penShort = shortPenLabel(zone);
    const canConnectMachine = !me || Boolean(me.devices);

    const remoteModeBtn = doc.querySelector('#host-mode button[data-mode="remote"]');
    if (remoteModeBtn) remoteModeBtn.hidden = !canConnectMachine;
    if (!canConnectMachine && mode === 'remote') {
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
    const errors = { ...localBuilt.errors };
    const normalizedName = localBuilt.normalized && localBuilt.normalized.name;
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

    const fieldsVisible = mode === 'local';
    if (stepFieldsEl) stepFieldsEl.hidden = !fieldsVisible;
    if (step2TitleEl) step2TitleEl.textContent = '2. What do you want to share?';

    const showNameErr = fieldsVisible && !privateName && (touched.name || rawName.trim().length > 0) ? errors.name : '';
    const showTargetErr = fieldsVisible && (touched.target || rawTarget.trim().length > 0) ? errors.target : '';
    const showNoteErr = fieldsVisible && (touched.note || rawNote.trim().length > 0) ? errors.note : '';
    setFieldErr(nameErrEl, showNameErr);
    setFieldErr(targetErrEl, showTargetErr);
    setFieldErr(noteErrEl, showNoteErr);

    const fieldsValid = Object.keys(errors).length === 0;

    if (mode === 'local') {
      if (step3TitleEl) {
        step3TitleEl.textContent = isWork
          ? '3. Run this command on this workstation'
          : '3. Run this command on this computer';
      }
      if (connectFlowEl) connectFlowEl.hidden = true;
      if (cmdBoxEl) cmdBoxEl.hidden = false;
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
      if (step3TitleEl) step3TitleEl.textContent = '2. Connect that machine';
      if (connectFlowEl) connectFlowEl.hidden = false;
      if (cmdBoxEl) cmdBoxEl.hidden = true;
      if (wizardTipEl) wizardTipEl.hidden = true;

      const flow = buildConnectFlow({
        pen: penShort,
        localOS,
        targetOS: os,
        loginServer: (me && me.network && me.network.login_server) || (me && me.login_server) || '',
      });
      currentStep1Cmd = flow.step1Cmd;
      currentStep2Cmd = flow.step2Cmd;
      currentCmd = '';
      commandReady = false;

      if (penlockNoteEl) penlockNoteEl.textContent = flow.explainer;
      if (step1CmdEl) step1CmdEl.textContent = flow.step1Cmd;
      if (step1HintEl) step1HintEl.textContent = flow.step1Hint;
      if (step2CardTitleEl) {
        step2CardTitleEl.textContent = os === 'win'
          ? '2. Install Hogman and connect (on the Windows machine)'
          : '2. Install Hogman and connect (on the Mac or Linux machine)';
      }
      renderDownloads(flow.downloads, flow.installCmd);
      if (step2CmdEl) step2CmdEl.textContent = flow.step2Cmd;
      if (step2HintEl) step2HintEl.textContent = flow.step2Hint;
      if (step3NoteEl) step3NoteEl.textContent = flow.step3Note;
    }

    if (copyBtn) copyBtn.disabled = !commandReady;
    if (copiedEl) copiedEl.textContent = '';
    if (step1CopiedEl) step1CopiedEl.textContent = '';
    if (installCopiedEl) installCopiedEl.textContent = '';
    if (step2CopiedEl) step2CopiedEl.textContent = '';
  };

  function setMode(nextMode) {
    mode = nextMode === 'remote' ? 'remote' : 'local';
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
      if (!commandReady || !currentCmd) return;
      const ok = await copyToClipboard(currentCmd, copyBtn, clipboard, { doc });
      if (copiedEl) copiedEl.textContent = ok ? 'Copied.' : 'Copy failed \u2014 select the command above.';
    };
  }

  if (step1CopyBtn) {
    step1CopyBtn.onclick = async () => {
      if (!currentStep1Cmd) return;
      const ok = await copyToClipboard(currentStep1Cmd, step1CopyBtn, clipboard, { doc });
      if (step1CopiedEl) step1CopiedEl.textContent = ok ? 'Copied.' : 'Copy failed \u2014 select the command above.';
    };
  }

  if (installCopyBtn) {
    installCopyBtn.onclick = async () => {
      if (!currentInstallCmd) return;
      const ok = await copyToClipboard(currentInstallCmd, installCopyBtn, clipboard, { doc });
      if (installCopiedEl) installCopiedEl.textContent = ok ? 'Copied.' : 'Copy failed \u2014 select the command above.';
    };
  }

  if (step2CopyBtn) {
    step2CopyBtn.onclick = async () => {
      if (!currentStep2Cmd) return;
      const ok = await copyToClipboard(currentStep2Cmd, step2CopyBtn, clipboard, { doc });
      if (step2CopiedEl) step2CopiedEl.textContent = ok ? 'Copied.' : 'Copy failed \u2014 select the command above.';
    };
  }

  render();

  return {
    refresh: render,
    setMode,
    getMode: () => mode,
    notifyKeyCancelled() {},
    syncPendingKeys() {},
    destroy() {},
  };
}
