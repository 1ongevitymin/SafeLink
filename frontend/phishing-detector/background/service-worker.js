// ============================================================
// SafeLink Service Worker (Manifest V3) - 디버그 완료본
// ============================================================

import { CONFIG } from './config.js';
import { ApiService } from './api-service.js';
import { StorageService } from './storage-service.js';

const scanCache    = new Map();
const pendingScans = new Map();

const REACT_APP_BASE = 'http://localhost:5173';

// 설정 헬퍼: chrome.storage에서 user_config 읽기
async function getUserConfig() {
  const result = await chrome.storage.local.get('user_config');
  return {
    autoScan:    true,
    blockDanger: true,
    ...(result.user_config || {})
  };
}

// proceeded_urls 처리 함수들
async function isProceeded(url) {
  const { proceeded_urls = [] } = await chrome.storage.local.get('proceeded_urls');
  return proceeded_urls.includes(url);
}

async function addProceeded(url) {
  const { proceeded_urls = [] } = await chrome.storage.local.get('proceeded_urls');
  if (!proceeded_urls.includes(url)) {
    await chrome.storage.local.set({ proceeded_urls: [...proceeded_urls, url] });
  }
}

async function removeProceeded(url) {
  const { proceeded_urls = [] } = await chrome.storage.local.get('proceeded_urls');
  await chrome.storage.local.set({ proceeded_urls: proceeded_urls.filter(u => u !== url) });
}

// 내비게이션 이벤트 감지 및 스캔 판단
chrome.webNavigation.onBeforeNavigate.addListener(async ({ tabId, url, frameId }) => {
  if (frameId !== 0) return;

  if (isProceedRequest(url)) {
    const target = new URL(url).searchParams.get('url') || '';
    if (target) {
      scanCache.delete(target);
      await addProceeded(target);
      try { await chrome.tabs.update(tabId, { url: target }); } catch {}
    }
    return;
  }

  if (!isEligibleUrl(url)) return;
  if (isBlockedPage(url)) return;
  if (pendingScans.has(url)) return;

  const config = await getUserConfig();
  if (!config.autoScan) return;  

  if (await isProceeded(url)) {
    const onComplete = (tabIdUpdated, info) => {
      if (tabIdUpdated === tabId && info.status === 'complete') {
        chrome.tabs.onUpdated.removeListener(onComplete);
        removeProceeded(url);
      }
    };
    chrome.tabs.onUpdated.addListener(onComplete);
    return;
  }

  const cached = getCachedResult(url);
  if (cached) {
    await updateBadge(tabId, cached.level);
    if (cached.level === 'DANGER' && config.blockDanger) {
      await redirectToBlocked(tabId, url, cached, { from: 'cached' });
    }
  } else {
    if (config.blockDanger) {
      await interceptAndScan(url, tabId);
    } else {
      await silentScan(url, tabId);
    }
  }
});

chrome.webNavigation.onHistoryStateUpdated.addListener(async ({ tabId, url, frameId }) => {
  if (frameId !== 0) return;
  if (!isEligibleUrl(url)) return;
  if (isBlockedPage(url)) return;
  if (pendingScans.has(url)) return;

  const config = await getUserConfig();
  if (!config.autoScan) return;

  if (await isProceeded(url)) return;

  const cached = getCachedResult(url);
  if (cached) {
    await updateBadge(tabId, cached.level);
    if (cached.level === 'DANGER' && config.blockDanger) {
      await redirectToBlocked(tabId, url, cached, { from: 'cached' });
    }
  } else {
    await silentScan(url, tabId);
  }
});

// 실시간 차단용 스캔 및 결과 공유 로직
async function interceptAndScan(originalUrl, tabId) {
  if (pendingScans.has(originalUrl)) return;
  pendingScans.set(originalUrl, true);

  const checkingUrl = `${REACT_APP_BASE}/blocked?mode=checking&url=${encodeURIComponent(originalUrl)}&tabId=${tabId}`;

  try {
    await chrome.tabs.update(tabId, { url: checkingUrl });
  } catch {
    pendingScans.delete(originalUrl);
    return;
  }

  await updateBadge(tabId, 'scanning');
  const resultKey = `scan_result_pending_${tabId}`;

  const scanPromise = ApiService.scanUrl(originalUrl)
    .then(async (result) => {
      setCachedResult(originalUrl, result);
      await StorageService.addScanHistory({ url: originalUrl, result, timestamp: Date.now() });
      await updateBadge(tabId, result.level);

      // 리액트 화면 갱신용 데이터 전달
      await chrome.storage.local.set({
        [resultKey]: { originalUrl, result, error: null }
      });

      const cfg = await getUserConfig();
      if (result.level === 'DANGER' && cfg.blockDanger) {
        await redirectToBlocked(tabId, originalUrl, result, { from: 'checking' });
      } else {
        try { await chrome.tabs.update(tabId, { url: originalUrl }); } catch {}
      }
    })
    .catch(async (err) => {
      console.error('[SafeLink] Scan failed:', err.message);
      await updateBadge(tabId, 'error');

      // 에러 발생 시 원래 화면 복구 유도
      await chrome.storage.local.set({
        [resultKey]: { originalUrl, result: null, error: err.message }
      });

      try { await chrome.tabs.update(tabId, { url: originalUrl }); } catch {}
    })
    .finally(() => pendingScans.delete(originalUrl));

  pendingScans.set(originalUrl, scanPromise);
}

// 백그라운드 무소음 스캔
async function silentScan(url, tabId) {
  if (pendingScans.has(url)) return;
  await updateBadge(tabId, 'scanning');

  const scanPromise = ApiService.scanUrl(url)
    .then(async (result) => {
      setCachedResult(url, result);
      await StorageService.addScanHistory({ url, result, timestamp: Date.now() });
      await updateBadge(tabId, result.level);

      const cfg = await getUserConfig();
      if (result.level === 'DANGER' && cfg.blockDanger) {
        await redirectToBlocked(tabId, url, result, { from: 'cached' });
      }
    })
    .catch(async () => { await updateBadge(tabId, 'error'); })
    .finally(() => pendingScans.delete(url));

  pendingScans.set(url, scanPromise);
}

// 빌드 및 리다이렉트 유틸리티
function buildBlockedUrl(dangerousUrl, result, opts = {}) {
  const p = new URLSearchParams({
    mode: 'danger',
    url: dangerousUrl,
    level: result.level,
    safety_score: String(result.safety_score ?? ''),
    risk_score: String(result.risk_score ?? ''),
    prediction_label: result.prediction_label || '',
    rule_reasons: result.rule_reasons || '',
    scan_id: String(result.id || ''),
    from: opts.from || 'checking',
  });
  return `${REACT_APP_BASE}/blocked?${p.toString()}`;
}

async function redirectToBlocked(tabId, dangerousUrl, result, opts) {
  try {
    await chrome.tabs.update(tabId, { url: buildBlockedUrl(dangerousUrl, result, opts) });
  } catch (err) {
    console.error('[SafeLink] Redirect failed:', err.message);
  }
}

async function updateBadge(tabId, status) {
  const cfgs = {
    scanning:   { text: '...', color: '#6366F1' },
    SAFE:       { text: '✓',   color: '#10B981' },
    SUSPICIOUS: { text: '!',   color: '#F59E0B' },
    DANGER:     { text: '✕',   color: '#EF4444' },
    error:      { text: 'E',   color: '#6B7280' },
  };
  const cfg = cfgs[status] || cfgs.error;
  try {
    await chrome.action.setBadgeText({ text: cfg.text, tabId });
    await chrome.action.setBadgeBackgroundColor({ color: cfg.color, tabId });
  } catch {}
}

function isEligibleUrl(url) {
  if (!url) return false;
  const excluded = [
    'chrome://', 'chrome-extension://', 'edge://',
    'about:', 'data:', 'javascript:', 'file://',
    'devtools://', 'moz-extension://',
    'http://localhost', 'https://localhost',
    'http://127.0.0.1', 'https://127.0.0.1',
    'http://0.0.0.0', 'https://0.0.0.0',
  ];
  return !excluded.some(p => url.startsWith(p));
}

function isBlockedPage(url) {
  return url.startsWith(`${REACT_APP_BASE}/blocked`);
}

function isProceedRequest(url) {
  if (!url.startsWith(`${REACT_APP_BASE}/blocked`)) return false;
  try { return new URL(url).searchParams.get('proceed') === '1'; } catch { return false; }
}

function getCachedResult(url) {
  const c = scanCache.get(url);
  if (!c) return null;
  const ttl = CONFIG.CACHE_TTL_MS || 5 * 60 * 1000;
  if (Date.now() - c.timestamp > ttl) { scanCache.delete(url); return null; }
  return c.result;
}

function setCachedResult(url, result) {
  scanCache.set(url, { result, timestamp: Date.now() });
  if (scanCache.size > 100) scanCache.delete(scanCache.keys().next().value);
}

// 런타임 메시지 청취 리스너
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'GET_CURRENT_STATUS') {
    chrome.tabs.query({ active: true, currentWindow: true })
      .then(([tab]) => {
        if (!tab) return sendResponse({ error: 'No active tab' });
        sendResponse({ url: tab.url, result: getCachedResult(tab.url), isScanning: pendingScans.has(tab.url) });
      })
      .catch(err => sendResponse({ error: err.message }));
    return true;
  }

  if (message.type === 'RESCAN_URL') {
    const { url, tabId } = message;
    scanCache.delete(url);
    pendingScans.delete(url);
    removeProceeded(url).then(async () => {
      await updateBadge(tabId, 'scanning');
      // 팝업에서 온 재스캔은 탭을 리다이렉트하지 않고 스캔만 수행
      ApiService.scanUrl(url)
        .then(async (result) => {
          setCachedResult(url, result);
          await StorageService.addScanHistory({ url, result, timestamp: Date.now() });
          await updateBadge(tabId, result.level);
          // 결과를 팝업에 직접 전달
          try {
            chrome.runtime.sendMessage({ type: 'SCAN_RESULT', result, tabId });
          } catch {}
          sendResponse({ success: true, result });
        })
        .catch(async (err) => {
          await updateBadge(tabId, 'error');
          try {
            chrome.runtime.sendMessage({ type: 'SCAN_ERROR', error: err.message, tabId });
          } catch {}
          sendResponse({ error: err.message });
        });
    });
    return true;
  }

  if (message.type === 'UPDATE_CONFIG') {
    StorageService.saveConfig(message.config)
      .then(() => sendResponse({ success: true }))
      .catch(err => sendResponse({ error: err.message }));
    return true;
  }

  if (message.type === 'PROCEED_ANYWAY') {
    scanCache.delete(message.url);
    addProceeded(message.url).then(() => sendResponse({ success: true }));
    return true;
  }
});

console.log('[SafeLink] Service Worker initialized');