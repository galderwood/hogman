import { buildJoinCommands, parseJoinHash } from './commands.js';

const CHROME_EXTENSION_URL = 'https://chromewebstore.google.com/detail/hogman/mgokdogedagoejnjmjpmbcmicbmhplkk';
const FIREFOX_EXTENSION_URL = 'https://addons.mozilla.org/firefox/addon/hogman/';

function replaceLinks(doc, container, items, sep) {
  if (!container) return;
  container.replaceChildren();
  items.forEach(([label, href], idx) => {
    if (sep && idx > 0) container.append(doc.createTextNode(sep));
    const a = doc.createElement('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = label;
    container.append(a);
  });
}

function applyWorkTheme(doc, zone, forShare) {
  const $ = id => doc.getElementById(id);
  doc.documentElement.dataset.theme = 'work';
  doc.title = (forShare ? 'Bridge · ' : 'Join · ') + 'Hogman for Work';
  const meta = doc.querySelector && doc.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', '#14181f');
  if (doc.querySelectorAll) {
    doc.querySelectorAll('link[rel="icon"]').forEach(link => {
      link.setAttribute('href', '/join/assets/work-favicon.svg');
      link.setAttribute('type', 'image/svg+xml');
      if (link.removeAttribute) link.removeAttribute('sizes');
    });
  }

  $('brand-link').href = 'https://work.hogman.network/';
  $('brand-link').setAttribute('aria-label', 'Hogman for Work');
  $('brand-name').textContent = 'Hogman';
  $('brand-tag').hidden = false;
  $('gate-pill').textContent = 'Network gate';

  replaceLinks(doc, $('nav-links'), [
    ['Onboarding guide', 'https://work.hogman.network/docs/join.html'],
    ['Bridging guide', 'https://work.hogman.network/docs/share.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
    ['work.hogman.network', 'https://work.hogman.network/'],
  ]);

  $('vpn-note').replaceChildren(
    Object.assign(doc.createElement('strong'), { textContent: 'Using a corporate VPN (or ProtonVPN, WireGuard)? ' }),
    doc.createTextNode('macOS VPN apps override the system automatic proxy while connected. Use the Hogman browser extension ('),
    Object.assign(doc.createElement('a'), {
      href: CHROME_EXTENSION_URL,
      target: '_blank',
      rel: 'noopener noreferrer',
      textContent: 'Chrome Web Store',
    }),
    doc.createTextNode(' or '),
    Object.assign(doc.createElement('a'), {
      href: FIREFOX_EXTENSION_URL,
      target: '_blank',
      rel: 'noopener noreferrer',
      textContent: 'Firefox Add-ons',
    }),
    doc.createTextNode(' \u2014 open its popup and turn on '),
    Object.assign(doc.createElement('code'), { textContent: zone }),
    doc.createTextNode('), or pause the VPN while visiting pen dashboards in Safari.')
  );
  if ($('win-vpn-note')) {
    $('win-vpn-note').replaceChildren(
      Object.assign(doc.createElement('strong'), { textContent: 'Using a corporate VPN (or ProtonVPN, WireGuard)? ' }),
      doc.createTextNode('Use the Hogman browser extension ('),
      Object.assign(doc.createElement('a'), {
        href: CHROME_EXTENSION_URL,
        target: '_blank',
        rel: 'noopener noreferrer',
        textContent: 'Chrome Web Store',
      }),
      doc.createTextNode(' or '),
      Object.assign(doc.createElement('a'), {
        href: FIREFOX_EXTENSION_URL,
        target: '_blank',
        rel: 'noopener noreferrer',
        textContent: 'Firefox Add-ons',
      }),
      doc.createTextNode(' \u2014 open its popup and turn on '),
      Object.assign(doc.createElement('code'), { textContent: zone }),
      doc.createTextNode('), or set Firefox\u2019s built-in '),
      Object.assign(doc.createElement('em'), { textContent: 'Automatic proxy configuration URL' }),
      doc.createTextNode(' to the address printed by '),
      Object.assign(doc.createElement('code'), { textContent: 'hogman' }),
      doc.createTextNode('.')
    );
  }

  $('foot-tagline').textContent = 'Hogman for Work \u00b7 Private HTTPS access';
  replaceLinks(doc, $('foot-links'), [
    ['work.hogman.network', 'https://work.hogman.network/'],
    ['Onboarding guide', 'https://work.hogman.network/docs/join.html'],
    ['Security', 'https://work.hogman.network/docs/security.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
  ], ' \u00b7 ');
  if (forShare) {
    $('title').textContent = 'Bridge into ' + zone;
  }
}

export function initJoinPage({
  doc = document,
  loc = location,
  nav = navigator,
  storage,
  hist = history,
  fetchFn = fetch,
} = {}) {
  const $ = id => doc.getElementById(id);
  const err = m => {
    const e = $('err');
    e.textContent = m;
    e.hidden = false;
    $('what').textContent = '';
  };

  // The secret is kept for this tab only (so a refresh still works) and taken
  // out of the address bar and browser history. Always validate before writing
  // to sessionStorage and clear any stale secret when an invalid fragment arrives.
  const KEY = 'hogman-link';
  const rawHash = loc.hash.slice(1);
  let store = null;
  try {
    store = storage === undefined ? sessionStorage : storage;
  } catch (_) {
    store = null;
  }
  hist.replaceState(null, '', loc.pathname);

  let hash = rawHash;
  if (!hash && store) {
    try {
      hash = store.getItem(KEY) || '';
    } catch (_) {
      hash = '';
    }
  }

  const parsed = parseJoinHash(hash, loc.host);
  if (!parsed.ok) {
    if (rawHash && store && typeof store.removeItem === 'function') {
      try {
        store.removeItem(KEY);
      } catch (_) {}
    }
    err(parsed.error);
    return Promise.resolve();
  }
  if (rawHash && store) {
    try {
      const idx = parsed.cleanLink.indexOf('#');
      if (idx >= 0) {
        const sanitizedFrag = parsed.cleanLink.slice(idx + 1) + (parsed.fresh ? '&fresh=1' : '');
        store.setItem(KEY, sanitizedFrag);
      }
    } catch (_) {
      // sessionStorage can throw in restricted privacy contexts; continue in memory.
    }
  }

  const applyNetworkCertState = n => {
    if (n.cert_mode && n.cert_mode !== 'public') {
      err('This network returned an unrecognized certificate mode.');
      return false;
    }
    const certWarn = $('cert-wait');
    if (certWarn) {
      const hc = n.home_cert;
      if (hc && (hc.state === 'capacity_wait' || hc.state === 'rate_limited')) {
        const mins = hc.retry_after_sec > 0 ? Math.max(1, Math.ceil(hc.retry_after_sec / 60)) : 0;
        const when = mins > 0 ? `try again in ~${mins} min` : 'try again shortly';
        certWarn.textContent = `Your pen\u2019s HTTPS certificate is still being issued (capacity); ${when}. You can connect this computer now, and home.${n.zone} will open once the certificate is ready.`;
        certWarn.hidden = false;
      } else if (hc && hc.state === 'issuing') {
        certWarn.textContent = `Your pen\u2019s HTTPS certificate is still being issued \u2014 home.${n.zone} will finish coming online in a minute.`;
        certWarn.hidden = false;
      } else {
        certWarn.hidden = true;
      }
    }
    return true;
  };

  const renderFreshBanner = (zone, isWork) => {
    const fb = $('fresh-banner');
    if (!fb || !parsed.fresh || !zone) return;
    const noun = isWork ? 'network' : 'pen';
    fb.replaceChildren(
      doc.createTextNode(`Your ${noun} `),
      Object.assign(doc.createElement('strong'), { textContent: zone }),
      doc.createTextNode(' is ready. We also sent a backup copy of this setup link to your email. Run the command below to connect your first computer.'),
    );
    fb.hidden = false;
  };

  let copyToastTimer = null;
  const copyBtnTimers = new WeakMap();
  const showCopyToast = (message, isError = false) => {
    const toast = $('copy-toast');
    if (!toast) return;
    if (copyToastTimer !== null) clearTimeout(copyToastTimer);
    toast.textContent = message;
    if (toast.classList && typeof toast.classList.toggle === 'function') {
      toast.classList.toggle('is-error', Boolean(isError));
    }
    toast.hidden = false;
    copyToastTimer = setTimeout(() => {
      copyToastTimer = null;
      toast.hidden = true;
      toast.textContent = '';
      if (toast.classList && typeof toast.classList.remove === 'function') {
        toast.classList.remove('is-error');
      }
    }, isError ? 2500 : 2000);
    if (copyToastTimer && typeof copyToastTimer.unref === 'function') copyToastTimer.unref();
  };
  const copyWithFeedback = async (text, btn, statusEl, okStatus, failStatus) => {
    try {
      await nav.clipboard.writeText(text);
      if (btn && typeof btn === 'object') {
        const prev = copyBtnTimers.get(btn);
        const origLabel = prev ? prev.origLabel : btn.textContent;
        if (prev && prev.tid !== null) clearTimeout(prev.tid);
        btn.textContent = 'Copied';
        const tid = setTimeout(() => {
          copyBtnTimers.delete(btn);
          btn.textContent = origLabel;
        }, 1600);
        if (tid && typeof tid.unref === 'function') tid.unref();
        copyBtnTimers.set(btn, { origLabel, tid });
      }
      if (statusEl && okStatus) statusEl.textContent = okStatus;
      showCopyToast('Copied to clipboard', false);
      return true;
    } catch (_) {
      if (statusEl && failStatus) statusEl.textContent = failStatus;
      showCopyToast('Copy failed', true);
      return false;
    }
  };

  // Phones can't run the join command. For short-code links (pen code, device,
  // invite, or share — typically scanned from a QR or opened after signup on a
  // phone), show the short code with Copy buttons instead of a dead-end red error.
  if (/iPhone|iPad|iPod|Android/i.test(nav.userAgent)) {
    if (parsed.shortJoin && $('mobile-pen-code')) {
      const mobileCode = parsed.shortJoin || parsed.code || '';
      const isPen = parsed.kind === 'pen_code';
      const isShareMobile = parsed.kind === 'share';
      const mobileRoleFlag = parsed.kind === 'device' ? '--device' : '--member';
      if ($('mobile-pen-code-val')) $('mobile-pen-code-val').textContent = mobileCode;
      if ($('mobile-pen-code-cmd-arg')) $('mobile-pen-code-cmd-arg').textContent = `${mobileRoleFlag} ${mobileCode}`;
      if (isShareMobile && $('mobile-pen-code-hint')) {
        $('mobile-pen-code-hint').replaceChildren(
          doc.createTextNode('Already have Hogman on that computer? Run '),
          Object.assign(doc.createElement('code'), { textContent: '~/hogman share <name> <target> --link-stdin' }),
          doc.createTextNode(' and paste the code above when prompted.'),
        );
      }
      if (!isPen && $('mobile-pen-code-lead')) {
        $('mobile-pen-code-lead').textContent = isShareMobile
          ? 'Phones can\'t share directly — open this link on the computer you want to share from, or use this one-time share setup code with Hogman:'
          : 'Phones can\'t join directly yet — the Hogman phone app is coming soon. Open this link on your computer, or enter this one-time setup code with Hogman:';
      }
      $('what').textContent = isPen
        ? 'Use this pen code on a Mac, Linux, or Windows computer.'
        : (isShareMobile
            ? 'Use this share setup code on a Mac, Linux, or Windows computer.'
            : 'Use this setup code on a Mac, Linux, or Windows computer.');
      $('mobile-pen-code').hidden = false;
      if ($('mobile-copy-code')) {
        $('mobile-copy-code').onclick = () => copyWithFeedback(
          mobileCode,
          $('mobile-copy-code'),
          $('mobile-copied'),
          'Code copied.',
          'Copy failed — select the code above.',
        );
      }
      if ($('mobile-copy-link')) {
        $('mobile-copy-link').onclick = () => copyWithFeedback(
          parsed.cleanLink,
          $('mobile-copy-link'),
          $('mobile-copied'),
          'Link copied.',
          'Copy failed — copy the link from your browser.',
        );
      }
      return fetchFn('/hogman/v1/network').then(r => (r.ok ? r.json() : null)).then(n => {
        if (!n || !n.zone) return;
        const isWork = n.theme === 'work';
        $('title').textContent = (isShareMobile ? 'Share into ' : 'Join ') + n.zone;
        renderFreshBanner(n.zone, isWork);
        if (isWork) {
          applyWorkTheme(doc, n.zone, isShareMobile);
          if (isPen) {
            $('what').textContent = 'Use this join code on a Mac, Linux, or Windows computer.';
            if ($('mobile-pen-code-lead')) {
              $('mobile-pen-code-lead').textContent =
                'Phones can\'t join directly yet — the Hogman phone app is coming soon. Open this link on your computer, or enter this join code with Hogman:';
            }
          }
        }
        if (!applyNetworkCertState(n)) {
          $('mobile-pen-code').hidden = true;
        }
      }).catch(() => {});
    }
    err('Phones can\'t join yet: the Hogman phone app is coming soon. ' +
        'For now, open this link on a macOS, Linux, or Windows computer.');
    return Promise.resolve();
  }

  const { kind, forShare, cleanLink } = parsed;
  const isPenCode = kind === 'pen_code';
  const host = loc.host;
  let isWorkTheme = false;
  let penZone = '';
  let activeOS = /Windows/.test(nav.userAgent) ? 'win' : 'unix';
  const shareBuilderEl = $('share-builder');
  const shareNameEl = $('share-name');
  const sharePrivateEl = $('share-private');
  const shareTargetEl = $('share-target');
  const shareNoteEl = $('share-note');
  const shareNameRowEl = $('share-name-row');
  const sharePreviewEl = $('share-preview');
  const shareNoteLabelEl = $('share-note-label');
  const shareNameErrEl = $('share-name-err');
  const shareTargetErrEl = $('share-target-err');
  const shareNoteErrEl = $('share-note-err');
  const hasShareBuilder = Boolean(forShare && shareBuilderEl && shareNameEl && shareTargetEl);

  const touched = { name: false, target: false, note: false };
  let unixCmd = '';
  let longCmd = '';
  let existingCmd = '';
  let winStartCmd = '';
  let winManualCmd = '';
  let winExistingCmd = '';
  let commandReady = true;

  const setFieldErr = (el, msg) => {
    if (!el) return;
    el.textContent = msg || '';
    el.hidden = !msg;
  };

  const setCopyDisabled = disabled => {
    if ($('copy')) $('copy').disabled = disabled;
    if ($('win-copy')) $('win-copy').disabled = disabled;
  };

  const updateSharePlaceholders = () => {
    if (!hasShareBuilder) return;
    if (shareNameEl) {
      shareNameEl.placeholder = isWorkTheme ? 'cooler-1' : 'photos';
    }
    if (shareTargetEl) {
      const folderEx = activeOS === 'win' ? 'C:\\Photos' : '~/Photos';
      shareTargetEl.placeholder = isWorkTheme
        ? `http://192.168.1.40, 8080, or ${folderEx}`
        : `8080, http://192.168.1.40, or ${folderEx}`;
    }
  };

  const renderCommands = () => {
    if (!hasShareBuilder) {
      const built = buildJoinCommands({ host, cleanLink, forShare, isWork: isWorkTheme });
      unixCmd = built.startCmd;
      longCmd = built.manualCmd;
      existingCmd = built.existingCmd || '';
      winStartCmd = built.winStartCmd;
      winManualCmd = built.winManualCmd;
      winExistingCmd = built.winExistingCmd || '';
      commandReady = true;
      $('cmd').textContent = unixCmd;
      $('cmd-manual').textContent = longCmd;
      if ($('win-cmd')) $('win-cmd').textContent = winStartCmd;
      if ($('win-cmd-manual')) $('win-cmd-manual').textContent = winManualCmd;
      if ($('unix-existing-box')) {
        $('unix-existing-box').hidden = !existingCmd;
        if ($('cmd-existing')) $('cmd-existing').textContent = existingCmd;
      }
      if ($('win-existing-box')) {
        $('win-existing-box').hidden = !winExistingCmd;
        if ($('win-cmd-existing')) $('win-cmd-existing').textContent = winExistingCmd;
      }
      setCopyDisabled(false);
      return;
    }

    const privateName = Boolean(sharePrivateEl && sharePrivateEl.checked);
    const rawName = String(shareNameEl.value || '');
    const rawTarget = String(shareTargetEl.value || '');
    const rawNote = String((shareNoteEl && shareNoteEl.value) || '');

    if (shareNameRowEl) shareNameRowEl.hidden = privateName;
    if (shareNoteLabelEl) {
      shareNoteLabelEl.textContent = privateName
        ? 'Portal label (recommended — stays inside the pen)'
        : 'Description (optional)';
    }

    const built = buildJoinCommands({
      host,
      cleanLink,
      forShare: true,
      isWork: isWorkTheme,
      share: { name: rawName, target: rawTarget, privateName, note: rawNote },
    });

    if (sharePreviewEl) {
      const z = penZone || 'your-pen';
      if (privateName) {
        sharePreviewEl.textContent = `Random address under .${z} (friendly label stays inside the pen).`;
      } else if (!built.errors.name && rawName.trim()) {
        sharePreviewEl.textContent = `Address: https://${rawName.trim().toLowerCase()}.${z} (site names appear in public certificate logs; contents stay private).`;
      } else {
        sharePreviewEl.textContent = `Becomes https://<name>.${z} (site names appear in public certificate logs; contents stay private).`;
      }
    }

    const showNameErr = !privateName && (touched.name || rawName.trim().length > 0) ? built.errors.name : '';
    const showTargetErr = (touched.target || rawTarget.trim().length > 0) ? built.errors.target : '';
    const showNoteErr = (touched.note || rawNote.trim().length > 0) ? built.errors.note : '';
    setFieldErr(shareNameErrEl, showNameErr);
    setFieldErr(shareTargetErrEl, showTargetErr);
    setFieldErr(shareNoteErrEl, showNoteErr);

    commandReady = built.ok;
    if (built.ok) {
      unixCmd = built.startCmd;
      longCmd = built.manualCmd;
      existingCmd = built.existingCmd || '';
      winStartCmd = built.winStartCmd;
      winManualCmd = built.winManualCmd;
      winExistingCmd = built.winExistingCmd || '';
      $('cmd').textContent = unixCmd;
      $('cmd-manual').textContent = longCmd;
      if ($('win-cmd')) $('win-cmd').textContent = winStartCmd;
      if ($('win-cmd-manual')) $('win-cmd-manual').textContent = winManualCmd;
      if ($('unix-existing-box')) {
        $('unix-existing-box').hidden = !existingCmd;
        if ($('cmd-existing')) $('cmd-existing').textContent = existingCmd;
      }
      if ($('win-existing-box')) {
        $('win-existing-box').hidden = !winExistingCmd;
        if ($('win-cmd-existing')) $('win-cmd-existing').textContent = winExistingCmd;
      }
      setCopyDisabled(false);
    } else {
      unixCmd = '';
      longCmd = '';
      existingCmd = '';
      winStartCmd = '';
      winManualCmd = '';
      winExistingCmd = '';
      const placeholder = privateName
        ? 'Enter what to share above to build your command.'
        : 'Enter a site name and what to share above to build your command.';
      $('cmd').textContent = placeholder;
      $('cmd-manual').textContent = placeholder;
      if ($('win-cmd')) $('win-cmd').textContent = placeholder;
      if ($('win-cmd-manual')) $('win-cmd-manual').textContent = placeholder;
      if ($('unix-existing-box')) $('unix-existing-box').hidden = true;
      if ($('win-existing-box')) $('win-existing-box').hidden = true;
      setCopyDisabled(true);
    }
    if ($('copied')) $('copied').textContent = '';
    if ($('win-copied')) $('win-copied').textContent = '';
  };

  if (shareBuilderEl) shareBuilderEl.hidden = !hasShareBuilder;
  if (hasShareBuilder) {
    shareNameEl.oninput = () => { touched.name = true; renderCommands(); };
    shareTargetEl.oninput = () => { touched.target = true; renderCommands(); };
    if (sharePrivateEl) sharePrivateEl.onchange = () => { renderCommands(); };
    if (shareNoteEl) shareNoteEl.oninput = () => { touched.note = true; renderCommands(); };
    doc.querySelectorAll('#share-presets button').forEach(btn => {
      btn.onclick = () => {
        const preset = btn.dataset.preset;
        if (preset === 'port') {
          shareTargetEl.value = '8080';
        } else if (preset === 'folder') {
          shareTargetEl.value = activeOS === 'win' ? 'C:\\Photos' : '~/Photos';
        } else if (preset === 'lan') {
          shareTargetEl.value = 'http://192.168.1.40';
        }
        touched.target = true;
        renderCommands();
      };
    });
  }

  updateSharePlaceholders();
  renderCommands();

  $('manual').hidden = false;
  if ($('win-manual')) $('win-manual').hidden = false;
  // Sharing doesn't need browser proxy setup or VPN coexistence steps.
  if ($('expect-intro')) $('expect-intro').hidden = forShare;
  if ($('win-expect-intro')) $('win-expect-intro').hidden = forShare;
  $('proxy-note').hidden = forShare;
  $('vpn-note').hidden = forShare;
  if ($('win-proxy-note')) $('win-proxy-note').hidden = forShare;
  if ($('win-vpn-note')) $('win-vpn-note').hidden = forShare;
  if (forShare) {
    $('expect-head').textContent = 'What to expect on macOS';
    if ($('win-expect-head')) $('win-expect-head').textContent = 'What to expect on Windows';
  }

  const updateLead = () => {
    if (forShare) {
      if (isWorkTheme) {
        $('lead').textContent = 'Pick a name and target below, then run the command on the on-site computer or bridge machine:';
      } else if (activeOS === 'win') {
        $('lead').textContent = 'Pick a name and what to share below, then paste the command into PowerShell on that Windows computer:';
      } else {
        $('lead').textContent = 'Pick a name and what to share below, then paste the command into a terminal on that computer:';
      }
      return;
    }
    $('lead').textContent = activeOS === 'win'
      ? 'Open PowerShell on the Windows computer you want to join, and paste this:'
      : 'Open Terminal on the computer you want to join, and paste this:';
  };

  const show = os => {
    activeOS = os === 'win' ? 'win' : 'unix';
    const isWin = activeOS === 'win';
    $('unix-panel').hidden = isWin;
    $('win-panel').hidden = !isWin;
    $('lead').hidden = false;
    $('join-details').hidden = forShare;
    $('share-details').hidden = !forShare;
    $('sums-line').hidden = false;
    updateSharePlaceholders();
    updateLead();
    doc.querySelectorAll('.tabs button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.os === activeOS)));
  };
  doc.querySelectorAll('.tabs button').forEach(b => { b.onclick = () => show(b.dataset.os); });
  show(activeOS);

  $('copy').onclick = () => {
    if (!commandReady || !unixCmd) return;
    return copyWithFeedback(unixCmd, $('copy'), $('copied'), 'Copied.', 'Copy failed — select the command above.');
  };
  if ($('win-copy')) {
    $('win-copy').onclick = () => {
      if (!commandReady || !winStartCmd) return;
      return copyWithFeedback(winStartCmd, $('win-copy'), $('win-copied'), 'Copied.', 'Copy failed — select the command above.');
    };
  }
  if ($('copy-existing')) {
    $('copy-existing').onclick = () => {
      if (!existingCmd) return;
      return copyWithFeedback(existingCmd, $('copy-existing'), $('copied-existing'), 'Copied.', 'Copy failed — select the command above.');
    };
  }
  if ($('win-copy-existing')) {
    $('win-copy-existing').onclick = () => {
      if (!winExistingCmd) return;
      return copyWithFeedback(winExistingCmd, $('win-copy-existing'), $('win-copied-existing'), 'Copied.', 'Copy failed — select the command above.');
    };
  }
  $('redeem').textContent = isPenCode
    ? 'confirms the pen, asks you to pick your name, and validates'
    : (kind === 'invite' ? 'asks you to pick your name, validates' : 'verifies');

  return fetchFn('/hogman/v1/network').then(r => {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(n => {
    if (!n || !n.zone) throw new Error('missing zone');
    const isWork = n.theme === 'work';
    isWorkTheme = isWork;
    penZone = n.zone;
    doc.querySelectorAll('.zone').forEach(el => { el.textContent = '.' + n.zone; });
    if ($('proxy-zone')) $('proxy-zone').textContent = n.zone;
    if ($('vpn-zone')) $('vpn-zone').textContent = n.zone;
    if ($('win-proxy-zone')) $('win-proxy-zone').textContent = n.zone;
    if ($('win-vpn-zone')) $('win-vpn-zone').textContent = n.zone;
    $('title').textContent = (forShare ? 'Share into ' : 'Join ') + n.zone;
    if (isWork) {
      applyWorkTheme(doc, n.zone, forShare);
    }
    renderFreshBanner(n.zone, isWork);
    updateSharePlaceholders();
    renderCommands();
    updateLead();
    if (isPenCode) {
      const warnCopy = isWork
        ? 'This command embeds a reusable join code — only share it with people who belong in this network.'
        : 'This command embeds a reusable pen code — only share it with people who belong in this pen.';
      if ($('key-warn')) $('key-warn').textContent = warnCopy;
      if ($('win-key-warn')) $('win-key-warn').textContent = warnCopy;
      if ($('pen-code-device-note')) {
        $('pen-code-device-note').hidden = false;
        if (isWork) {
          $('pen-code-device-note').replaceChildren(
            doc.createTextNode('Already a member adding another workstation for yourself? Use '),
            Object.assign(doc.createElement('strong'), { textContent: 'Add a device' }),
            doc.createTextNode(' in the portal instead.'),
          );
        }
      }
    }
    $('what').textContent = isPenCode
      ? (isWork
          ? 'Join this private network with a join code. Run the command below and pick a handle.'
          : 'Join this pen with a pen code. Run the command below and pick a handle.')
      : kind === 'invite'
        ? (isWork ? 'You have been invited to join this private network. This link works once.' : 'You have been invited. This link works once.')
        : kind === 'share'
          ? (isWork
              ? 'Bridge a local LAN controller or internal web app into this pen. This link works once, for an hour.'
              : 'Put an app or folder into this pen from this computer. This link works once, for an hour.')
          : parsed.fresh
            ? (isWork
                ? 'Connect your first computer to this private network. This setup link works once, for an hour.'
                : 'Connect your first computer to this pen. This setup link works once, for an hour.')
            : 'Add another device. This link works once, for an hour.';
    if (!applyNetworkCertState(n)) return;
    $('main').hidden = false;
  }).catch(() => err('Could not reach the network. Try again shortly.'));
}

if (typeof document !== 'undefined') {
  initJoinPage();
}
