import { replaceLinks } from './dom.js';

export function applyWorkTheme(doc) {
  const $ = id => doc.getElementById(id);
  if (doc.documentElement && doc.documentElement.dataset) {
    doc.documentElement.dataset.theme = 'work';
  }
  if (doc.body && doc.body.classList) {
    doc.body.classList.add('work-theme');
  }
  doc.title = 'Directory · Hogman for Work';

  const meta = doc.querySelector && doc.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', '#14181f');
  if (doc.querySelectorAll) {
    doc.querySelectorAll('link[rel="icon"]').forEach(link => {
      link.setAttribute('href', '/work-favicon.svg');
      link.setAttribute('type', 'image/svg+xml');
      if (link.removeAttribute) link.removeAttribute('sizes');
    });
    doc.querySelectorAll('.zone').forEach(node => {
      if (node.setAttribute) node.setAttribute('aria-label', 'Network domain');
    });
  }

  if ($('brand-link') && $('brand-link').setAttribute) {
    $('brand-link').setAttribute('aria-label', 'Network home');
  }
  if ($('brand-name')) $('brand-name').textContent = 'Hogman';
  if ($('brand-tag')) $('brand-tag').hidden = false;
  if ($('status-pill-text')) $('status-pill-text').textContent = 'Connected · Private HTTPS';
  if ($('sites-title')) $('sites-title').textContent = 'Shared in this network';
  if ($('sites-empty-suffix')) {
    $('sites-empty-suffix').textContent = ' to connect a computer or bridge an app or folder.';
  }
  if ($('foot-tagline')) $('foot-tagline').textContent = 'Hogman for Work \u00b7 Open source (AGPL-3.0)';
  replaceLinks(doc, $('foot-links'), [
    ['Docs', 'https://work.hogman.network/docs/'],
    ['Security', 'https://work.hogman.network/docs/security.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
  ], ' \u00b7 ');
}
