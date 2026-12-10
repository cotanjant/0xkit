// Operator dashboard client. Uses Solana Ed25519 challenge-response login; keeps CSRF token in memory only.

const state = {
  csrfToken: '',
  kits: [],
  editingId: null,
};

const els = {
  loginView: document.getElementById('login-view'),
  dashView: document.getElementById('dash-view'),
  logoutBtn: document.getElementById('dash-logout'),
  walletButtons: document.getElementById('wallet-buttons'),
  loginStatus: document.getElementById('login-status'),
  sessionMeta: document.getElementById('session-meta'),
  tabKits: document.getElementById('dtab-kits'),
  tabOrders: document.getElementById('dtab-orders'),
  tabAudits: document.getElementById('dtab-audits'),
  panelKits: document.getElementById('dpanel-kits'),
  panelOrders: document.getElementById('dpanel-orders'),
  panelAudits: document.getElementById('dpanel-audits'),
  kitsList: document.getElementById('admin-kits-list'),
  ordersList: document.getElementById('admin-orders-list'),
  auditsList: document.getElementById('admin-audits-list'),
  kitFormTitle: document.getElementById('kit-form-title'),
  kitForm: document.getElementById('kit-form'),
  kfId: document.getElementById('kf-id'),
  kfName: document.getElementById('kf-name'),
  kfSlug: document.getElementById('kf-slug'),
  kfVersion: document.getElementById('kf-version'),
  kfSummary: document.getElementById('kf-summary'),
  kfTags: document.getElementById('kf-tags'),
  kfPrice: document.getElementById('kf-price'),
  kfUsdc: document.getElementById('kf-usdc'),
  kfUsdt: document.getElementById('kf-usdt'),
  kfActive: document.getElementById('kf-active'),
  kfStock: document.getElementById('kf-stock'),
  kfUnlimited: document.getElementById('kf-unlimited'),
  kfMode: document.getElementById('kf-mode'),
  kfPayload: document.getElementById('kf-payload'),
  kfLicense: document.getElementById('kf-license'),
  kfCancel: document.getElementById('kf-cancel'),
  kfStatus: document.getElementById('kf-status'),
  archiveBox: document.getElementById('archive-box'),
  archiveInfo: document.getElementById('archive-info'),
  archiveInput: document.getElementById('kf-archive'),
  archiveUploadBtn: document.getElementById('archive-upload-btn'),
  archiveClearBtn: document.getElementById('archive-clear-btn'),
  archiveStatus: document.getElementById('archive-status'),
  auditFilter: document.getElementById('audit-filter'),
};

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function parsePriceToAtomic(input) {
  const clean = String(input || '').trim();
  if (!/^\d+(\.\d{1,6})?$/.test(clean)) return null;
  const [whole, frac = ''] = clean.split('.');
  const atomic = BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, '0'));
  if (atomic < 10_000n || atomic > 100_000_000_000n) return null;
  return Number(atomic);
}

function detectSolanaProviders() {
  const providers = [];
  const seen = new Set();

  const add = (label, provider) => {
    if (!provider || typeof provider.connect !== 'function' || typeof provider.signMessage !== 'function') {
      return;
    }
    if (seen.has(provider)) return;
    seen.add(provider);
    providers.push({ label, provider });
  };

  if (window.phantom?.solana) add('Phantom', window.phantom.solana);
  if (window.solflare) add('Solflare', window.solflare);
  if (window.backpack?.solana) add('Backpack', window.backpack.solana);
  if (window.backpack) add('Backpack', window.backpack);
  if (window.solana) add('Solana Wallet', window.solana);

  return providers;
}

function renderWalletButtons() {
  if (!els.walletButtons) return;
  const providers = detectSolanaProviders();
  if (!providers.length) {
    els.walletButtons.innerHTML = `
      <button type="button" id="retry-wallet-btn" class="btn btn--primary">Detect Solana Wallet</button>
      <p class="t-small muted">Install or unlock Phantom, Solflare, or Backpack in this browser to sign in.</p>`;
    document.getElementById('retry-wallet-btn')?.addEventListener('click', () => {
      renderWalletButtons();
      if (!detectSolanaProviders().length) {
        els.loginStatus.textContent = 'No Solana wallet provider detected on window.';
      }
    });
    return;
  }

  els.walletButtons.innerHTML = providers
    .map(
      (p, idx) =>
        `<button type="button" class="btn ${idx === 0 ? 'btn--primary' : 'btn--secondary'}" data-wallet-idx="${idx}">Sign in with ${esc(p.label)}</button>`,
    )
    .join('');

  els.walletButtons.querySelectorAll('[data-wallet-idx]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number.parseInt(btn.getAttribute('data-wallet-idx') || '0', 10);
      const chosen = providers[idx];
      if (chosen) signInWithWallet(chosen.provider, chosen.label);
    });
  });
}

async function signInWithWallet(provider, label) {
  try {
    els.loginStatus.textContent = `Connecting ${label}...`;
    const conn = await provider.connect();
    const publicKey = conn?.publicKey?.toString?.() || provider.publicKey?.toString?.();
    if (!publicKey) {
      els.loginStatus.textContent = 'Wallet did not return a public key.';
      return;
    }

    els.loginStatus.textContent = 'Requesting single-use login challenge...';
    const chRes = await adminFetch('/api/admin/challenge', { method: 'POST' });
    const chData = await chRes.json();
    if (!chRes.ok) {
      els.loginStatus.textContent = chData.error || 'Could not obtain sign-in challenge.';
      return;
    }

    els.loginStatus.textContent = `Approve message signature in ${label}...`;
    const msgBytes = new TextEncoder().encode(chData.message);
    const signed = await provider.signMessage(msgBytes, 'utf8');
    const rawSig = signed?.signature instanceof Uint8Array
      ? signed.signature
      : signed instanceof Uint8Array
        ? signed
        : new Uint8Array(signed?.signature || []);

    if (rawSig.length !== 64) {
      els.loginStatus.textContent = 'Wallet returned an invalid Ed25519 signature.';
      return;
    }

    els.loginStatus.textContent = 'Verifying Ed25519 signature...';
    const loginRes = await adminFetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        publicKey,
        signature: bytesToBase64(rawSig),
        nonce: chData.nonce,
      }),
    });
    const loginData = await loginRes.json();
    if (!loginRes.ok) {
      els.loginStatus.textContent = loginData.error || 'Wallet authorization failed.';
      return;
    }

    state.csrfToken = loginData.csrfToken;
    showAuthenticated(loginData.expiresAt, loginData.wallet || publicKey);
  } catch (err) {
    els.loginStatus.textContent = err?.message || 'Wallet sign-in cancelled or failed.';
  }
}

async function adminFetch(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = new Headers(opts.headers || {});
  headers.set('X-Requested-With', '0xkit-admin');
  if (method !== 'GET' && method !== 'HEAD' && state.csrfToken) {
    headers.set('X-CSRF-Token', state.csrfToken);
  }
  const res = await fetch(path, { ...opts, method, headers, credentials: 'same-origin' });
  if (
    res.status === 401 &&
    path !== '/api/admin/login' &&
    path !== '/api/admin/challenge' &&
    path !== '/api/admin/session'
  ) {
    showLoggedOut('Session expired. Sign in again.');
  }
  return res;
}

function showLoggedOut(msg = '') {
  state.csrfToken = '';
  els.loginView.hidden = false;
  els.dashView.hidden = true;
  els.logoutBtn.hidden = true;
  els.loginStatus.textContent = msg;
  renderWalletButtons();
}

function showAuthenticated(expiresAt, wallet = '') {
  els.loginView.hidden = true;
  els.dashView.hidden = false;
  els.logoutBtn.hidden = false;
  const shortWallet = wallet ? `${wallet.slice(0, 4)}...${wallet.slice(-4)}` : 'operator';
  const expText = expiresAt ? ` · expires ${new Date(expiresAt * 1000).toLocaleTimeString()}` : '';
  els.sessionMeta.textContent = `${shortWallet}${expText}`;
  loadKits();
}

function switchTab(name) {
  const tabs = [
    ['kits', els.tabKits, els.panelKits],
    ['orders', els.tabOrders, els.panelOrders],
    ['audits', els.tabAudits, els.panelAudits],
  ];
  for (const [key, btn, panel] of tabs) {
    const active = key === name;
    btn.setAttribute('aria-selected', String(active));
    panel.hidden = !active;
  }
  if (name === 'kits') loadKits();
  if (name === 'orders') loadOrders();
  if (name === 'audits') loadAudits();
}

function resetKitForm() {
  state.editingId = null;
  els.kfId.value = '';
  els.kitFormTitle.textContent = 'Create kit';
  els.kitForm.reset();
  els.kfVersion.value = '1.0.0';
  els.kfPrice.value = '79';
  els.kfUsdc.checked = true;
  els.kfUsdt.checked = true;
  els.kfActive.checked = true;
  els.kfUnlimited.checked = false;
  els.kfStock.disabled = false;
  els.kfStock.value = '25';
  els.kfLicense.value = 'Single buyer license, delivered as-is, all sales final.';
  els.kfCancel.hidden = true;
  els.archiveBox.hidden = true;
  els.kfStatus.textContent = '';
  els.archiveStatus.textContent = '';
}

function populateKitForm(kit) {
  state.editingId = kit.id;
  els.kfId.value = kit.id;
  els.kitFormTitle.textContent = `Edit ${kit.name}`;
  els.kfName.value = kit.name;
  els.kfSlug.value = kit.slug;
  els.kfVersion.value = kit.version;
  els.kfSummary.value = kit.summary;
  els.kfTags.value = (kit.stackTags || []).join(', ');
  els.kfPrice.value = kit.priceDisplay;
  els.kfUsdc.checked = kit.acceptedTokens.includes('USDC');
  els.kfUsdt.checked = kit.acceptedTokens.includes('USDT');
  els.kfActive.checked = kit.active;
  els.kfUnlimited.checked = kit.stock === null;
  els.kfStock.disabled = kit.stock === null;
  els.kfStock.value = kit.stock === null ? '0' : String(kit.stock);
  els.kfMode.value = kit.deliveryMode;
  els.kfPayload.value = kit.deliveryPayload || '';
  els.kfLicense.value = kit.licenseNote || '';
  els.kfCancel.hidden = false;
  els.archiveBox.hidden = false;
  els.archiveInfo.textContent = kit.hasArchive
    ? `${kit.archiveFilename} (${(kit.archiveSize / 1024).toFixed(1)} KB, sha256: ${kit.archiveSha256?.slice(0, 16)}...)`
    : 'No encrypted archive uploaded yet.';
  els.kfStatus.textContent = '';
  els.archiveStatus.textContent = '';
}

async function loadKits() {
  const res = await adminFetch('/api/admin/kits');
  if (!res.ok) return;
  const data = await res.json();
  state.kits = data.kits || [];
  renderKitsList();
}

function renderKitsList() {
  if (!state.kits.length) {
    els.kitsList.innerHTML = '<div class="dash-item"><p class="muted">No kits in D1 yet. Create your first kit on the right.</p></div>';
    return;
  }

  els.kitsList.innerHTML = state.kits
    .map((k) => {
      const stockText = k.stock === null ? 'Unlimited' : `${k.stock} left`;
      const stateText = k.active ? 'Active' : 'Hidden';
      return `
        <div class="dash-item" data-admin-kit="${esc(k.id)}">
          <div class="dash-item__top">
            <strong>${esc(k.name)} <span class="t-small muted">v${esc(k.version)}</span></strong>
            <span class="mono">${esc(k.priceDisplay)} ${esc(k.acceptedTokens.join('/'))}</span>
          </div>
          <div class="dash-item__meta">
            <span>/${esc(k.slug)}</span>
            <span>${esc(stateText)}</span>
            <span>Stock: ${esc(stockText)}</span>
            <span>Archive: ${k.hasArchive ? esc(k.archiveFilename) : 'none'}</span>
          </div>
          <div class="dash-inline">
            <button type="button" class="btn btn--secondary dash-mini" data-edit="${esc(k.id)}">Edit</button>
            <button type="button" class="btn btn--secondary dash-mini" data-toggle-active="${esc(k.id)}">${k.active ? 'Hide' : 'Publish'}</button>
            ${k.stock !== null ? `<button type="button" class="btn btn--secondary dash-mini" data-stock-delta="${esc(k.id)}" data-delta="-1">-1 stock</button><button type="button" class="btn btn--secondary dash-mini" data-stock-delta="${esc(k.id)}" data-delta="1">+1 stock</button>` : ''}
            <button type="button" class="btn btn--secondary dash-mini" data-delete="${esc(k.id)}">Delete</button>
          </div>
        </div>`;
    })
    .join('');

  els.kitsList.querySelectorAll('[data-edit]').forEach((b) => {
    b.addEventListener('click', () => {
      const kit = state.kits.find((x) => x.id === b.getAttribute('data-edit'));
      if (kit) populateKitForm(kit);
    });
  });

  els.kitsList.querySelectorAll('[data-toggle-active]').forEach((b) => {
    b.addEventListener('click', async () => {
      const kit = state.kits.find((x) => x.id === b.getAttribute('data-toggle-active'));
      if (!kit) return;
      await adminFetch(`/api/admin/kits/${encodeURIComponent(kit.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: !kit.active }),
      });
      loadKits();
    });
  });

  els.kitsList.querySelectorAll('[data-stock-delta]').forEach((b) => {
    b.addEventListener('click', async () => {
      const kit = state.kits.find((x) => x.id === b.getAttribute('data-stock-delta'));
      const delta = Number.parseInt(b.getAttribute('data-delta') || '0', 10);
      if (!kit || kit.stock === null) return;
      const nextStock = Math.max(0, kit.stock + delta);
      await adminFetch(`/api/admin/kits/${encodeURIComponent(kit.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ stock: nextStock }),
      });
      loadKits();
    });
  });

  els.kitsList.querySelectorAll('[data-delete]').forEach((b) => {
    b.addEventListener('click', async () => {
      const id = b.getAttribute('data-delete');
      if (!id) return;
      const res = await adminFetch(`/api/admin/kits/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (res.ok && state.editingId === id) resetKitForm();
      loadKits();
    });
  });
}

async function loadOrders() {
  const res = await adminFetch('/api/admin/orders');
  if (!res.ok) return;
  const data = await res.json();
  const orders = data.orders || [];
  if (!orders.length) {
    els.ordersList.innerHTML = '<div class="dash-item"><p class="muted">No orders recorded yet.</p></div>';
    return;
  }
  els.ordersList.innerHTML = orders
    .map((o) => `
      <div class="dash-item">
        <div class="dash-item__top">
          <strong>${esc(o.kitName)} (${esc(o.amountDisplay)} ${esc(o.token)})</strong>
          <span class="mono">${esc(o.status)}</span>
        </div>
        <div class="dash-item__meta">
          <span>Ref: ${esc(o.reference)}</span>
          <span>Downloads: ${o.downloadCount}</span>
          <span>${new Date(o.createdAt * 1000).toLocaleString()}</span>
        </div>
        ${o.txSignature ? `<div class="mono muted">tx: ${esc(o.txSignature)}</div>` : ''}
      </div>`)
    .join('');
}

async function loadAudits() {
  const outcome = els.auditFilter.value;
  const qs = outcome ? `?outcome=${encodeURIComponent(outcome)}` : '';
  const res = await adminFetch(`/api/admin/audits${qs}`);
  if (!res.ok) return;
  const data = await res.json();
  const audits = data.audits || [];
  if (!audits.length) {
    els.auditsList.innerHTML = '<div class="dash-item"><p class="muted">No audit entries matching this filter.</p></div>';
    return;
  }
  els.auditsList.innerHTML = audits
    .map((a) => `
      <div class="dash-item">
        <div class="dash-item__top">
          <strong>${esc(a.event)}</strong>
          <span class="mono outcome-${esc(a.outcome)}">${esc(a.outcome.toUpperCase())}</span>
        </div>
        <div class="dash-item__meta">
          <span>${new Date(a.createdAt * 1000).toLocaleString()}</span>
          ${a.reference ? `<span>Ref: ${esc(a.reference)}</span>` : ''}
        </div>
        <div class="mono muted">${esc(JSON.stringify(a.details))}</div>
      </div>`)
    .join('');
}

async function init() {
  renderWalletButtons();
  els.tabKits.addEventListener('click', () => switchTab('kits'));
  els.tabOrders.addEventListener('click', () => switchTab('orders'));
  els.tabAudits.addEventListener('click', () => switchTab('audits'));
  document.getElementById('new-kit-btn').addEventListener('click', resetKitForm);
  els.kfCancel.addEventListener('click', resetKitForm);
  document.getElementById('refresh-orders').addEventListener('click', loadOrders);
  document.getElementById('refresh-audits').addEventListener('click', loadAudits);
  els.auditFilter.addEventListener('change', loadAudits);

  els.kfUnlimited.addEventListener('change', () => {
    els.kfStock.disabled = els.kfUnlimited.checked;
  });

  els.kfName.addEventListener('input', () => {
    if (!state.editingId) {
      els.kfSlug.value = els.kfName.value
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 64);
    }
  });

  els.logoutBtn.addEventListener('click', async () => {
    await adminFetch('/api/admin/logout', { method: 'POST' });
    showLoggedOut('Signed out.');
  });

  els.kitForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const priceAtomic = parsePriceToAtomic(els.kfPrice.value);
    if (!priceAtomic) {
      els.kfStatus.textContent = 'Enter a valid stablecoin price with up to 6 decimals.';
      return;
    }
    const acceptedTokens = [];
    if (els.kfUsdc.checked) acceptedTokens.push('USDC');
    if (els.kfUsdt.checked) acceptedTokens.push('USDT');
    if (!acceptedTokens.length) {
      els.kfStatus.textContent = 'Select at least USDC or USDT.';
      return;
    }
    const stock = els.kfUnlimited.checked ? null : Number.parseInt(els.kfStock.value || '0', 10);
    const payload = {
      name: els.kfName.value.trim(),
      slug: els.kfSlug.value.trim(),
      version: els.kfVersion.value.trim(),
      summary: els.kfSummary.value.trim(),
      stackTags: els.kfTags.value.split(',').map((s) => s.trim()).filter(Boolean),
      priceAtomic,
      acceptedTokens,
      stock,
      active: els.kfActive.checked,
      deliveryMode: els.kfMode.value,
      deliveryPayload: els.kfPayload.value,
      licenseNote: els.kfLicense.value.trim(),
    };

    const isEdit = Boolean(state.editingId);
    const url = isEdit ? `/api/admin/kits/${encodeURIComponent(state.editingId)}` : '/api/admin/kits';
    const res = await adminFetch(url, {
      method: isEdit ? 'PATCH' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      els.kfStatus.textContent = data.error || 'Save failed.';
      return;
    }
    els.kfStatus.textContent = isEdit ? 'Kit updated.' : 'Kit created. You can now attach an encrypted archive below.';
    await loadKits();
    if (data.kit) populateKitForm(data.kit);
  });

  els.archiveUploadBtn.addEventListener('click', async () => {
    if (!state.editingId) return;
    const file = els.archiveInput.files?.[0];
    if (!file) {
      els.archiveStatus.textContent = 'Select a file first.';
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      els.archiveStatus.textContent = 'Archive exceeds 4 MB D1 chunk limit.';
      return;
    }
    els.archiveStatus.textContent = 'Encrypting and uploading chunks to D1...';
    const buf = await file.arrayBuffer();
    const res = await adminFetch(`/api/admin/kits/${encodeURIComponent(state.editingId)}/archive`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Filename': file.name,
      },
      body: buf,
    });
    const data = await res.json();
    if (!res.ok) {
      els.archiveStatus.textContent = data.error || 'Archive upload failed.';
      return;
    }
    els.archiveStatus.textContent = `Uploaded ${data.archiveChunkCount} encrypted chunks (${data.archiveSha256.slice(0, 12)}...).`;
    await loadKits();
    const updated = state.kits.find((k) => k.id === state.editingId);
    if (updated) populateKitForm(updated);
  });

  els.archiveClearBtn.addEventListener('click', async () => {
    if (!state.editingId) return;
    const res = await adminFetch(`/api/admin/kits/${encodeURIComponent(state.editingId)}/archive`, {
      method: 'DELETE',
    });
    if (res.ok) {
      els.archiveStatus.textContent = 'Archive removed.';
      await loadKits();
      const updated = state.kits.find((k) => k.id === state.editingId);
      if (updated) populateKitForm(updated);
    }
  });

  try {
    const res = await adminFetch('/api/admin/session');
    if (res.ok) {
      const data = await res.json();
      if (data.authenticated) {
        state.csrfToken = data.csrfToken;
        showAuthenticated(data.expiresAt, data.wallet);
      }
    }
  } catch {
    // Stay on login view when Worker API is offline
  }
}

init();
