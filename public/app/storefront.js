import { renderQrSvg } from './qr.js';

const STORAGE_KEY = '0xkit_active_order';
const POLL_MS = 4000;

const state = {
  kits: [],
  loaded: false,
  search: '',
  coin: 'ALL',
  tag: 'ALL',
  inStockOnly: false,
  order: null,
  pollTimer: null,
  countdownTimer: null,
};

const els = {
  kitsGrid: document.getElementById('kits-grid'),
  catalogCount: document.getElementById('catalog-count'),
  storeToolbar: document.getElementById('store-toolbar'),
  storeSearch: document.getElementById('store-search'),
  storeTags: document.getElementById('store-tags'),
  filterInStock: document.getElementById('filter-instock'),
  navNet: document.getElementById('nav-net'),
  mobileMenuBtn: document.getElementById('mobile-menu-btn'),
  mobileMenu: document.getElementById('mobile-menu'),
  modal: document.getElementById('checkout-modal'),
  modalClose: document.getElementById('modal-close-btn'),
  resumePill: document.getElementById('resume-order-pill'),
  kitSelect: document.getElementById('co-kit'),
  kitName: document.getElementById('co-kit-name'),
  kitSub: document.getElementById('co-kit-sub'),
  kitPrice: document.getElementById('co-kit-price'),
  orderForm: document.getElementById('order-form'),
  createBtn: document.getElementById('co-create-btn'),
  payStatus: document.getElementById('co-status'),
  payBox: document.getElementById('co-live'),
  qrWrap: document.getElementById('co-qr'),
  walletLink: document.getElementById('co-wallet-link'),
  amountVal: document.getElementById('co-amount'),
  recipientVal: document.getElementById('co-recipient'),
  refVal: document.getElementById('co-ref'),
  claimVal: document.getElementById('co-claim'),
  timerVal: document.getElementById('co-timer'),
  verifyBtn: document.getElementById('co-verify-btn'),
  resetBtn: document.getElementById('co-reset-btn'),
  unlockBox: document.getElementById('co-unlock'),
  unlockLinks: document.getElementById('co-unlock-links'),
  unlockPayload: document.getElementById('co-unlock-payload'),
  tabPay: document.getElementById('tab-pay'),
  tabRecover: document.getElementById('tab-recover'),
  panelPay: document.getElementById('panel-pay'),
  panelRecover: document.getElementById('panel-recover'),
  recoverForm: document.getElementById('recover-form'),
  recRef: document.getElementById('rec-ref'),
  recClaim: document.getElementById('rec-claim'),
  recSig: document.getElementById('rec-sig'),
  recStatus: document.getElementById('rec-status'),
};

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function stockBadge(kit) {
  if (kit.stock === null) return { text: 'Unlimited', cls: '' };
  if (kit.stock <= 0) return { text: 'Sold out', cls: 'is-out' };
  if (kit.stock <= 5) return { text: `${kit.stock} left`, cls: 'is-low' };
  return { text: `${kit.stock} in stock`, cls: '' };
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function deliveryLabel(kit) {
  if (kit.hasArchive && kit.archiveFilename) {
    const sz = formatBytes(kit.archiveSize);
    return `Archive: ${kit.archiveFilename}${sz ? ` (${sz})` : ''}`;
  }
  if (kit.hasPayload) return 'Encrypted delivery bundle';
  return 'Instant digital release';
}

function filteredKits() {
  const q = state.search.trim().toLowerCase();
  return state.kits.filter((kit) => {
    if (state.inStockOnly && !kit.inStock) return false;
    if (state.coin !== 'ALL' && !(kit.acceptedTokens || []).includes(state.coin)) return false;
    if (state.tag !== 'ALL' && !(kit.stackTags || []).includes(state.tag)) return false;
    if (q) {
      const hay = `${kit.name} ${kit.summary} ${(kit.stackTags || []).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderTagChips() {
  if (!els.storeTags) return;
  const tags = Array.from(new Set(state.kits.flatMap((k) => k.stackTags || []))).slice(0, 12);
  if (!tags.length) {
    els.storeTags.hidden = true;
    els.storeTags.innerHTML = '';
    return;
  }
  els.storeTags.hidden = false;
  els.storeTags.innerHTML = [
    `<button type="button" class="chip" data-tag="ALL" aria-pressed="${state.tag === 'ALL'}">All stacks</button>`,
    ...tags.map(
      (t) => `<button type="button" class="chip" data-tag="${esc(t)}" aria-pressed="${state.tag === t}">${esc(t)}</button>`,
    ),
  ].join('');

  els.storeTags.querySelectorAll('[data-tag]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.tag = btn.getAttribute('data-tag') || 'ALL';
      renderTagChips();
      renderCatalog();
    });
  });
}

function renderCatalog() {
  if (!els.kitsGrid) return;
  if (!state.loaded) return;

  if (els.storeToolbar) {
    els.storeToolbar.hidden = state.kits.length === 0;
  }

  if (!state.kits.length) {
    if (els.catalogCount) els.catalogCount.textContent = '0 kits available';
    els.kitsGrid.innerHTML = `
      <article class="kit-card kit-card--empty">
        <div class="store-eyebrow"><span class="status-dot" aria-hidden="true"></span><span>Restocking</span></div>
        <h3 class="t-h3">No kits are live right now</h3>
        <p class="t-lead">New releases appear here as soon as stock opens. Already purchased a kit? Recover your download anytime with your order reference and recovery key.</p>
        <div class="btn-row">
          <button type="button" id="empty-recover-btn" class="btn btn--primary">Recover an existing order</button>
        </div>
      </article>`;
    document.getElementById('empty-recover-btn')?.addEventListener('click', () => openModal('recover'));
    return;
  }

  const list = filteredKits();
  if (els.catalogCount) {
    els.catalogCount.textContent =
      list.length === state.kits.length
        ? `${state.kits.length} ${state.kits.length === 1 ? 'kit' : 'kits'} live`
        : `${list.length} of ${state.kits.length} kits`;
  }

  if (!list.length) {
    els.kitsGrid.innerHTML = `
      <article class="kit-card kit-card--empty">
        <h3 class="t-h3">No matching kits</h3>
        <p class="t-lead">Try clearing your search or stack filters to see all available kits.</p>
        <div class="btn-row">
          <button type="button" id="clear-filters-btn" class="btn btn--secondary">Clear filters</button>
        </div>
      </article>`;
    document.getElementById('clear-filters-btn')?.addEventListener('click', clearFilters);
    return;
  }

  els.kitsGrid.innerHTML = list
    .map((kit) => {
      const badge = stockBadge(kit);
      const tags = (kit.stackTags || [])
        .slice(0, 4)
        .map((t) => `<li>${esc(t)}</li>`)
        .join('');
      const tokens = (kit.acceptedTokens || ['USDC', 'USDT']).join(' / ');
      const disabled = kit.inStock ? '' : 'disabled aria-disabled="true"';
      const label = kit.inStock ? 'Buy now' : 'Sold out';
      return `
        <article class="kit-card" data-kit-id="${esc(kit.id)}">
          <div class="kit-card__top">
            <span class="kit-card__ver">v${esc(kit.version)}</span>
            <span class="kit-card__stock ${badge.cls}">${esc(badge.text)}</span>
          </div>
          <h3 class="t-card">${esc(kit.name)}</h3>
          <p class="kit-card__summary">${esc(kit.summary)}</p>
          ${tags ? `<ul class="kit-card__tags">${tags}</ul>` : ''}
          <span class="kit-card__delivery">${esc(deliveryLabel(kit))}</span>
          <div class="kit-card__foot">
            <div class="kit-card__price">${esc(kit.priceDisplay)}<small>${esc(tokens)}</small></div>
            <button type="button" class="btn btn--primary" data-select-kit="${esc(kit.id)}" ${disabled}>${label}</button>
          </div>
        </article>`;
    })
    .join('');

  els.kitsGrid.querySelectorAll('[data-select-kit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-select-kit');
      if (id) selectKitForCheckout(id);
      openModal('pay');
    });
  });
}

function clearFilters() {
  state.search = '';
  state.coin = 'ALL';
  state.tag = 'ALL';
  state.inStockOnly = false;
  if (els.storeSearch) els.storeSearch.value = '';
  if (els.filterInStock) els.filterInStock.setAttribute('aria-pressed', 'false');
  document.querySelectorAll('[data-coin]').forEach((b) => {
    b.setAttribute('aria-pressed', String(b.getAttribute('data-coin') === 'ALL'));
  });
  renderTagChips();
  renderCatalog();
}

function syncKitSelect(kits) {
  if (!els.kitSelect) return;
  const available = kits.filter((k) => k.inStock);
  if (!available.length) {
    els.kitSelect.innerHTML = '<option value="">No kits currently in stock</option>';
    if (els.createBtn) els.createBtn.disabled = true;
    updateSelectedKitSummary(null);
    return;
  }
  const prev = els.kitSelect.value;
  els.kitSelect.innerHTML = available
    .map(
      (k) =>
        `<option value="${esc(k.id)}">${esc(k.name)} (${esc(k.priceDisplay)} ${esc((k.acceptedTokens || []).join('/'))})</option>`,
    )
    .join('');
  if (prev && available.some((k) => k.id === prev)) {
    els.kitSelect.value = prev;
  }
  if (els.createBtn) els.createBtn.disabled = false;
  selectKitForCheckout(els.kitSelect.value);
}

function updateSelectedKitSummary(kit) {
  if (!kit) {
    if (els.kitName) els.kitName.textContent = 'No kit selected';
    if (els.kitSub) els.kitSub.textContent = '';
    if (els.kitPrice) els.kitPrice.textContent = '';
    return;
  }
  if (els.kitName) els.kitName.textContent = `${kit.name} (v${kit.version})`;
  if (els.kitSub) els.kitSub.textContent = deliveryLabel(kit);
  if (els.kitPrice) els.kitPrice.textContent = `${kit.priceDisplay} ${(kit.acceptedTokens || []).join('/')}`;
}

function selectKitForCheckout(kitId) {
  if (els.kitSelect && kitId) {
    els.kitSelect.value = kitId;
  }
  const kit = state.kits.find((k) => k.id === (els.kitSelect?.value || kitId)) || null;
  updateSelectedKitSummary(kit);

  const allowed = kit?.acceptedTokens || ['USDC', 'USDT'];
  const radios = els.orderForm?.querySelectorAll('input[name="token"]') || [];
  let checkedValid = false;
  radios.forEach((r) => {
    const ok = allowed.includes(r.value);
    r.disabled = !ok;
    if (!ok) r.checked = false;
    if (r.checked && ok) checkedValid = true;
  });
  if (!checkedValid) {
    const firstValid = Array.from(radios).find((r) => !r.disabled);
    if (firstValid) firstValid.checked = true;
  }

  // If user explicitly clicked Buy now on a different kit while no payment is locked yet, stay on order form
  if (!state.order && els.orderForm && els.payBox) {
    els.orderForm.hidden = false;
    els.payBox.hidden = true;
  }
}

async function loadKits() {
  try {
    const res = await fetch('/api/kits', { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error('HTTP error');
    const data = await res.json();
    state.kits = Array.isArray(data.kits) ? data.kits : [];
    state.loaded = true;
    if (els.navNet && data.network) {
      els.navNet.textContent = `Solana ${data.network === 'mainnet-beta' ? 'Mainnet' : data.network} · USDC / USDT`;
    }
    renderTagChips();
    renderCatalog();
    syncKitSelect(state.kits);
  } catch {
    state.loaded = true;
    if (els.catalogCount) els.catalogCount.textContent = 'Unavailable';
    if (els.kitsGrid) {
      els.kitsGrid.innerHTML = `
        <article class="kit-card kit-card--empty">
          <h3 class="t-h3">Storefront temporarily unreachable</h3>
          <p class="t-lead">Could not load live catalog data right now. Try refreshing in a moment.</p>
          <div class="btn-row"><button type="button" id="retry-load-btn" class="btn btn--secondary">Retry</button></div>
        </article>`;
      document.getElementById('retry-load-btn')?.addEventListener('click', loadKits);
    }
  }
}

function openModal(tab = 'pay') {
  if (!els.modal) return;
  els.modal.hidden = false;
  document.body.style.overflow = 'hidden';
  switchTab(tab);
}

function closeModal() {
  if (!els.modal) return;
  els.modal.hidden = true;
  document.body.style.overflow = '';
  syncResumePill();
}

function syncResumePill() {
  if (!els.resumePill) return;
  const active = Boolean(state.order) && (els.modal?.hidden ?? true);
  els.resumePill.hidden = !active;
}

function switchTab(name) {
  const isPay = name === 'pay';
  els.tabPay?.setAttribute('aria-selected', String(isPay));
  els.tabRecover?.setAttribute('aria-selected', String(!isPay));
  if (els.panelPay) els.panelPay.hidden = !isPay;
  if (els.panelRecover) els.panelRecover.hidden = isPay;
}

function stopTimers() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  if (state.countdownTimer) {
    clearInterval(state.countdownTimer);
    state.countdownTimer = null;
  }
}

function updateCountdown() {
  if (!state.order || !els.timerVal) return;
  const rem = Math.max(0, state.order.expiresAt - Math.floor(Date.now() / 1000));
  const min = String(Math.floor(rem / 60)).padStart(2, '0');
  const sec = String(rem % 60).padStart(2, '0');
  els.timerVal.textContent = rem > 0 ? `${min}:${sec} left` : 'Expired';
  if (rem === 0) {
    stopTimers();
    if (els.payStatus) {
      els.payStatus.textContent = 'Payment window expired. Cancel to start a new order if no funds were sent.';
    }
  }
}

function showUnlockedBundle(bundle, targetUnlockEl, targetLinksEl, targetPayloadEl) {
  stopTimers();
  targetUnlockEl.hidden = false;
  targetLinksEl.innerHTML = '';

  if (bundle.hasArchive) {
    const a = document.createElement('a');
    a.className = 'btn btn--primary';
    a.href = `/api/downloads/${encodeURIComponent(bundle.downloadToken)}?part=archive`;
    a.download = bundle.archiveFilename || 'kit-bundle.zip';
    a.textContent = `Download ${bundle.archiveFilename || 'kit archive'}`;
    targetLinksEl.appendChild(a);
  }

  if (bundle.hasPayload) {
    fetch(`/api/downloads/${encodeURIComponent(bundle.downloadToken)}?part=payload`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data && data.payload && targetPayloadEl) {
          targetPayloadEl.hidden = false;
          targetPayloadEl.textContent = data.payload;
        }
      })
      .catch(() => {});
  } else if (targetPayloadEl) {
    targetPayloadEl.hidden = true;
  }
}

function renderActiveOrder(order) {
  state.order = order;
  sessionStorage.setItem(STORAGE_KEY, JSON.stringify(order));
  els.orderForm.hidden = true;
  els.payBox.hidden = false;
  els.unlockBox.hidden = true;

  els.qrWrap.innerHTML = renderQrSvg(order.solanaPayUrl);
  els.walletLink.href = order.solanaPayUrl;
  els.amountVal.textContent = `${order.amountDisplay} ${order.token}`;
  els.recipientVal.textContent = order.recipient;
  els.refVal.textContent = order.orderRef;
  els.claimVal.textContent = order.claimToken;
  els.payStatus.textContent = 'Checking Solana RPC every 4 seconds for confirmation...';

  stopTimers();
  updateCountdown();
  state.countdownTimer = setInterval(updateCountdown, 1000);
  state.pollTimer = setInterval(() => verifyCurrentOrder(false), POLL_MS);
  syncResumePill();
}

async function verifyCurrentOrder(manual) {
  if (!state.order) return;
  if (manual && els.payStatus) {
    els.payStatus.textContent = 'Auditing Solana RPC for confirmed payment...';
  }
  try {
    const res = await fetch(`/api/orders/${encodeURIComponent(state.order.orderRef)}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ claimToken: state.order.claimToken }),
    });
    const data = await res.json();
    if (res.ok && data.status === 'paid') {
      els.payStatus.textContent = `Confirmed in slot ${data.verifiedSlot || 'finalized'}.`;
      showUnlockedBundle(data, els.unlockBox, els.unlockLinks, els.unlockPayload);
      loadKits();
      return;
    }
    if (data.status === 'pending') {
      if (manual) els.payStatus.textContent = 'No confirmed payment found yet. Waiting for wallet broadcast.';
      return;
    }
    els.payStatus.textContent = data.reason || data.error || 'Verification failed.';
    if (res.status === 410 || res.status === 422) {
      stopTimers();
    }
  } catch {
    if (manual) els.payStatus.textContent = 'Network error checking payment status.';
  }
}

function resetCheckout() {
  stopTimers();
  state.order = null;
  sessionStorage.removeItem(STORAGE_KEY);
  els.payBox.hidden = true;
  els.unlockBox.hidden = true;
  els.orderForm.hidden = false;
  els.payStatus.textContent = '';
  syncResumePill();
}

function setupCopyButtons() {
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.getAttribute('data-copy-target');
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = prev; }, 1400);
      } catch {
        // Clipboard unavailable
      }
    });
  });
}

function init() {
  setupCopyButtons();
  loadKits();

  els.storeSearch?.addEventListener('input', (e) => {
    state.search = e.target.value || '';
    renderCatalog();
  });

  document.querySelectorAll('[data-coin]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.coin = btn.getAttribute('data-coin') || 'ALL';
      document.querySelectorAll('[data-coin]').forEach((b) => {
        b.setAttribute('aria-pressed', String(b === btn));
      });
      renderCatalog();
    });
  });

  els.filterInStock?.addEventListener('click', () => {
    state.inStockOnly = !state.inStockOnly;
    els.filterInStock.setAttribute('aria-pressed', String(state.inStockOnly));
    renderCatalog();
  });

  els.mobileMenuBtn?.addEventListener('click', () => {
    const open = els.mobileMenu.hidden;
    els.mobileMenu.hidden = !open;
    els.mobileMenuBtn.setAttribute('aria-expanded', String(open));
  });

  document.querySelectorAll('[data-close-menu]').forEach((a) => {
    a.addEventListener('click', () => {
      els.mobileMenu.hidden = true;
      els.mobileMenuBtn?.setAttribute('aria-expanded', 'false');
    });
  });

  document.getElementById('open-recover-nav')?.addEventListener('click', () => openModal('recover'));
  document.getElementById('open-recover-footer')?.addEventListener('click', () => openModal('recover'));
  document.getElementById('open-recover-mobile')?.addEventListener('click', () => {
    els.mobileMenu.hidden = true;
    els.mobileMenuBtn?.setAttribute('aria-expanded', 'false');
    openModal('recover');
  });

  els.resumePill?.addEventListener('click', () => openModal('pay'));
  els.modalClose?.addEventListener('click', closeModal);
  els.modal?.addEventListener('click', (e) => {
    if (e.target === els.modal) closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && els.modal && !els.modal.hidden) closeModal();
  });

  els.kitSelect?.addEventListener('change', () => selectKitForCheckout(els.kitSelect.value));
  els.tabPay?.addEventListener('click', () => switchTab('pay'));
  els.tabRecover?.addEventListener('click', () => switchTab('recover'));
  els.verifyBtn?.addEventListener('click', () => verifyCurrentOrder(true));
  els.resetBtn?.addEventListener('click', resetCheckout);

  els.orderForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const kitId = els.kitSelect?.value;
    const token = els.orderForm.querySelector('input[name="token"]:checked')?.value;
    if (!kitId || !token) return;

    els.createBtn.disabled = true;
    els.payStatus.textContent = 'Generating Solana Pay reference...';
    try {
      const res = await fetch('/api/orders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kitId, token }),
      });
      const data = await res.json();
      if (!res.ok) {
        els.payStatus.textContent = data.error || 'Could not create order.';
        els.createBtn.disabled = false;
        return;
      }
      renderActiveOrder(data);
    } catch {
      els.payStatus.textContent = 'Store API unreachable. Try again shortly.';
      els.createBtn.disabled = false;
    }
  });

  els.recoverForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const orderRef = els.recRef.value.trim();
    const claimToken = els.recClaim.value.trim();
    const txSignature = els.recSig.value.trim();
    if (!orderRef || !claimToken) {
      els.recStatus.textContent = 'Enter both your order reference and recovery key.';
      return;
    }
    els.recStatus.textContent = 'Verifying order recovery key...';
    try {
      const res = await fetch('/api/orders/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          orderRef,
          claimToken,
          ...(txSignature ? { txSignature } : {}),
        }),
      });
      const data = await res.json();
      if (res.ok && data.status === 'paid') {
        els.recStatus.textContent = 'Order verified. Fresh 15-minute download ready.';
        const recUnlock = document.getElementById('rec-unlock');
        const recLinks = document.getElementById('rec-unlock-links');
        const recPayload = document.getElementById('rec-unlock-payload');
        showUnlockedBundle(data, recUnlock, recLinks, recPayload);
        return;
      }
      els.recStatus.textContent = data.reason || data.error || 'Could not recover order.';
    } catch {
      els.recStatus.textContent = 'Network error during recovery.';
    }
  });

  try {
    const saved = sessionStorage.getItem(STORAGE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed?.orderRef && parsed?.claimToken && parsed?.solanaPayUrl) {
        renderActiveOrder(parsed);
      }
    }
  } catch {
    sessionStorage.removeItem(STORAGE_KEY);
  }
}

init();
