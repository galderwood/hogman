import { replaceLinks } from './dom.js';

export function applyWorkTheme(doc) {
  const $ = id => doc.getElementById(id);
  doc.documentElement.dataset.theme = 'work';
  doc.title = 'Portal · Hogman for Work';
  const meta = doc.querySelector && doc.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', '#14181f');
  if (doc.querySelectorAll) {
    doc.querySelectorAll('link[rel="icon"]').forEach(link => {
      link.setAttribute('href', '/work-favicon.svg');
      link.setAttribute('type', 'image/svg+xml');
      if (link.removeAttribute) link.removeAttribute('sizes');
    });
  }

  if ($('brand-name')) $('brand-name').textContent = 'Hogman';
  if ($('brand-tag')) $('brand-tag').hidden = false;
  if ($('mobile-brand-name')) $('mobile-brand-name').textContent = 'Hogman';
  if ($('mobile-brand-tag')) $('mobile-brand-tag').hidden = false;

  if ($('nav-sites-label')) $('nav-sites-label').textContent = 'Bridges & apps';
  if ($('nav-members-label')) $('nav-members-label').textContent = 'Members';
  if ($('sites-title')) $('sites-title').textContent = 'Bridges & apps';
  if ($('devices-intro')) {
    $('devices-intro').textContent = 'Every enrolled staff workstation and bridge server across this pen. Remove a lost laptop or retired bridge at any time.';
  }
  if ($('audit-intro')) {
    $('audit-intro').textContent = 'Audit log of member onboarding, offboarding, role changes, device enrollments, and bridged services in this pen.';
  }
  if ($('status-pill-text')) $('status-pill-text').textContent = 'Connected · Private HTTPS';

  if ($('sites-empty')) {
    $('sites-empty').textContent = 'No bridged devices or apps yet. Use Share an app or bridge below to put a LAN controller or internal web app into this pen.';
  }

  if ($('add-personal')) $('add-personal').textContent = 'Add another workstation';
  if ($('connect-personal-title')) $('connect-personal-title').textContent = 'Add another workstation';
  if ($('connect-personal-desc')) {
    $('connect-personal-desc').textContent = 'Browse this pen from another staff workstation, laptop, or mobile device.';
  }
  if ($('connect-machine-title')) $('connect-machine-title').textContent = 'Connect an on-site machine';
  if ($('connect-machine-desc')) {
    $('connect-machine-desc').textContent = 'Host internal web apps or LAN bridges from an on-site server or always-on computer \u2014 run one initial terminal/SSH command, then manage everything on that box from your browser.';
  }
  if ($('connect-machine')) $('connect-machine').textContent = 'Connect an on-site machine';
  if ($('device-card-title')) {
    $('device-card-title').textContent = 'Add another workstation';
  }
  if ($('device-card-host-tip')) {
    $('device-card-host-tip').replaceChildren(
      doc.createTextNode('Want to bridge equipment from an on-site server instead? Use '),
      Object.assign(doc.createElement('a'), {
        href: '#connect',
        textContent: 'Connect an on-site machine',
      }),
      doc.createTextNode('.'),
    );
  }
  if ($('single-invite-title')) $('single-invite-title').textContent = 'Invite a member';
  if ($('invite-note')) {
    $('invite-note').placeholder = 'Who is it for? (e.g. Jordan \u2014 HVAC contractor, Store North)';
  }
  if ($('pen-code-title')) $('pen-code-title').textContent = 'Invite a team (join code)';
  if ($('pen-code-intro')) {
    $('pen-code-intro').textContent =
      'Turn this on when a team is onboarding at once. Anyone with the link can join as a regular member until it expires or hits the limit \u2014 then turn it off.';
  }
  if ($('pen-code-open-btn')) $('pen-code-open-btn').textContent = 'Turn on join code';
  if ($('pen-code-qr')) $('pen-code-qr').setAttribute('alt', 'QR code for the team join code');

  if ($('herd-title')) $('herd-title').textContent = 'Members';
  if ($('herd-recovery')) {
    $('herd-recovery').textContent = 'If a member has 0 devices, open Manage \u2192 Send device link to reconnect them (remove any lost device from Devices first). If every owner loses all devices, there is no account recovery \u2014 always maintain at least two owners.';
  }

  if ($('host-title')) $('host-title').textContent = 'Connect a machine or bridge an app';
  if ($('host-guide-link')) {
    $('host-guide-link').textContent = 'Bridging guide \u2192';
    $('host-guide-link').href = 'https://work.hogman.network/docs/share.html';
  }
  if ($('host-intro')) {
    $('host-intro').textContent = 'Connect an on-site server once to manage and bridge its apps from your browser, or bridge a LAN controller (plain HTTP is fine on the LAN) directly from this workstation over standard HTTPS (port 443).';
  }
  if ($('host-personal-tip')) {
    $('host-personal-tip').replaceChildren(
      doc.createTextNode('Want to browse this pen from another staff workstation instead? Use '),
      Object.assign(doc.createElement('a'), {
        href: '#devices',
        textContent: 'Devices \u2192 Add another workstation',
      }),
      doc.createTextNode('.'),
    );
  }
  if ($('host-hint-ctlog')) {
    $('host-hint-ctlog').replaceChildren(
      doc.createTextNode('Bridged site names appear in public certificate logs (traffic stays private) \u2014 check "Use a private random name" above if you want a random hostname. A pen hides devices from the internet; it does not patch firmware.'),
    );
  }

  if ($('settings-plan-title')) $('settings-plan-title').textContent = 'Network & plan';
  if ($('foot-tagline')) $('foot-tagline').textContent = 'Hogman for Work \u00b7 Open source (AGPL-3.0)';
  replaceLinks(doc, $('foot-links'), [
    ['Docs', 'https://work.hogman.network/docs/'],
    ['Bridging', 'https://work.hogman.network/docs/share.html'],
    ['Security', 'https://work.hogman.network/docs/security.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
  ], ' \u00b7 ');
}
