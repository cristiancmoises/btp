// BTPView frontend.
//
// All host-side operations route through `window.__TAURI__.invoke(name, args)`.
// There is no direct fetch(), no XHR, no localStorage of sensitive data.
// The Tauri runtime gates which commands are reachable; see commands.rs.

'use strict';

const { invoke } = window.__TAURI__.tauri;

// ─── element handles ─────────────────────────────────────────
const $ = (id) => document.getElementById(id);
const elAddr = $('addr');
const elFpr  = $('fpr');
const elForm = $('addrform');
const elWelcome = $('welcome');
const elDoc = $('doc');
const elError = $('error');
const elErrMsg = $('errmsg');
const elStatus = $('status');
const elFprShown = $('fprshown');

// ─── status helpers ──────────────────────────────────────────
function setStatus(text, kind = 'info') {
  elStatus.textContent = text;
  elStatus.style.color = kind === 'error' ? 'var(--bad)' :
                         kind === 'good'  ? 'var(--good)' :
                         kind === 'work'  ? 'var(--hl)' :
                                            'var(--dim)';
}

function showError(msg) {
  elWelcome.hidden = true;
  elDoc.hidden = true;
  elError.hidden = false;
  elErrMsg.textContent = msg;
  setStatus('error', 'error');
  elFprShown.textContent = '';
}

function showDocument(rendered) {
  elWelcome.hidden = true;
  elError.hidden = true;
  elDoc.hidden = false;
  // The HTML produced by render.rs is already escaped where needed;
  // it has been re-validated through the sandbox profile for HTML
  // blocks. We trust this string because it came from our own crate.
  elDoc.innerHTML = rendered.html;
  setStatus(`loaded · ${rendered.block_count} block(s)`, 'good');
  elFprShown.textContent = `signed by ${rendered.fingerprint_hex.slice(0, 16)}…`;
  elFprShown.title = `full fingerprint: ${rendered.fingerprint_hex}`;
  document.title = `${rendered.title} — BTPView`;

  // Hook in-page btp:// links so they route through fetch_btp.
  for (const a of elDoc.querySelectorAll('a[data-btp-href]')) {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      const href = a.getAttribute('data-btp-href');
      elAddr.value = href;
      elFpr.value = '';
      doFetch(href, null);
    });
  }
}

// ─── core: fetch + render ────────────────────────────────────
async function doFetch(url, fingerprint) {
  if (!url || !url.startsWith('btp://')) {
    showError('URL must start with btp://');
    return;
  }
  setStatus('connecting…', 'work');
  try {
    const rendered = await invoke('fetch_btp', { url, fingerprint });
    showDocument(rendered);
    // Add to history (fire-and-forget).
    invoke('history_add', {
      entry: {
        url,
        title: rendered.title,
        fingerprint_hex: rendered.fingerprint_hex,
        visited_unix: Math.floor(Date.now() / 1000),
      }
    }).catch(() => { /* history failures are non-fatal */ });
  } catch (err) {
    showError(String(err));
  }
}

elForm.addEventListener('submit', (e) => {
  e.preventDefault();
  doFetch(elAddr.value.trim(), elFpr.value.trim() || null);
});

// ─── history overlay ─────────────────────────────────────────
const elHistory = $('history');
const elHistList = $('histlist');

$('histbtn').addEventListener('click', async () => {
  elHistory.hidden = false;
  const entries = await invoke('history_list');
  if (!entries.length) {
    elHistList.innerHTML = '<p class="muted">No visits yet.</p>';
    return;
  }
  elHistList.innerHTML = '';
  for (const e of entries) {
    const card = document.createElement('div');
    card.className = 'hist-entry';
    card.innerHTML = `
      <div class="hist-title"></div>
      <div class="hist-url"></div>
      <div class="hist-meta"></div>
    `;
    card.querySelector('.hist-title').textContent = e.title || '(untitled)';
    card.querySelector('.hist-url').textContent   = e.url;
    const date = new Date(e.visited_unix * 1000).toLocaleString();
    card.querySelector('.hist-meta').textContent = `${date} · fpr ${e.fingerprint_hex.slice(0, 16)}…`;
    card.addEventListener('click', () => {
      elAddr.value = e.url;
      elFpr.value = e.fingerprint_hex;
      elHistory.hidden = true;
      doFetch(e.url, e.fingerprint_hex);
    });
    elHistList.appendChild(card);
  }
});

$('histclose').addEventListener('click', () => { elHistory.hidden = true; });

$('histclear').addEventListener('click', async () => {
  if (!confirm('Clear all history? This cannot be undone.')) return;
  await invoke('history_clear');
  elHistList.innerHTML = '<p class="muted">Cleared.</p>';
});

// ─── info overlay ────────────────────────────────────────────
const elInfo = $('info');
const elInfoBody = $('infobody');

$('infobtn').addEventListener('click', async () => {
  elInfo.hidden = false;
  const info = await invoke('app_info');
  elInfoBody.innerHTML = `
    <p><strong></strong> v<span></span></p>
    <p>Berkeley Transport Protocol — a post-quantum web browser.</p>
    <p>Verification stack:</p>
    <ul>
      <li>ML-KEM-1024 (FIPS 203) for the key exchange</li>
      <li>ML-DSA-87 (FIPS 204) for document signatures</li>
      <li>ChaCha20-Poly1305 for the channel AEAD</li>
      <li>BLAKE3-256 for digests and fingerprints</li>
    </ul>
    <p>Every document is verified before any pixel is rendered.</p>
    <hr>
    <p><strong>Project:</strong> <a id="lnkProj" href="#"></a></p>
    <p><strong>Source:</strong> <a id="lnkRepo" href="#"></a></p>
    <p><strong>Contact:</strong> <a id="lnkMail" href="#"></a></p>
    <hr>
    <p class="muted">AGPL-3.0-or-later · In Code We Trust.</p>
  `;
  // Fill in via textContent / href so user-supplied data (if it ever
  // becomes user-supplied) cannot leak through innerHTML.
  elInfoBody.querySelector('strong').textContent = info.name;
  elInfoBody.querySelector('span').textContent = info.version;
  const lp = elInfoBody.querySelector('#lnkProj');
  lp.href = info.project_url; lp.textContent = info.project_url;
  const lr = elInfoBody.querySelector('#lnkRepo');
  lr.href = info.repo_url;    lr.textContent = info.repo_url;
  const lm = elInfoBody.querySelector('#lnkMail');
  lm.href = `mailto:${info.contact_email}`;
  lm.textContent = info.contact_email;
});

$('infoclose').addEventListener('click', () => { elInfo.hidden = true; });

// ─── keyboard ────────────────────────────────────────────────
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    elHistory.hidden = true;
    elInfo.hidden = true;
  }
  if ((e.ctrlKey || e.metaKey) && e.key === 'l') {
    e.preventDefault();
    elAddr.focus();
    elAddr.select();
  }
});

// ─── initial state ───────────────────────────────────────────
setStatus('ready');
elAddr.focus();
