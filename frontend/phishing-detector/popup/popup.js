// ============================================================
// PhishGuard Popup Script
// ============================================================

// ---- DOM 요소 참조 ----
const $ = id => document.getElementById(id);

const els = {
  currentUrl:       $('currentUrl'),
  stateScanning:    $('stateScanning'),
  stateIdle:        $('stateIdle'),
  stateError:       $('stateError'),
  resultCard:       $('resultCard'),
  resultIcon:       $('resultIcon'),
  resultLevel:      $('resultLevel'),
  resultLabel:      $('resultLabel'),
  safetyScoreVal:   $('safetyScoreVal'),
  safetyGauge:      $('safetyGauge'),
  riskScoreVal:     $('riskScoreVal'),
  riskGauge:        $('riskGauge'),
  reasonSection:    $('reasonSection'),
  reasonText:       $('reasonText'),
  errorMsg:         $('errorMsg'),

  // 버튼
  settingsBtn:      $('settingsBtn'),
  rescanBtn:        $('rescanBtn'),
  historyBtn:       $('historyBtn'),
  backFromSettings: $('backFromSettings'),
  backFromHistory:  $('backFromHistory'),
  saveTokenBtn:     $('saveTokenBtn'),
  clearHistoryBtn:  $('clearHistoryBtn'),
  toggleVis:        $('toggleVis'),

  // 뷰
  mainView:         $('mainView'),
  settingsView:     $('settingsView'),
  historyView:      $('historyView'),

  // 입력
  tokenInput:       $('tokenInput'),
  tokenStatus:      $('tokenStatus'),
  autoScanToggle:   $('autoScanToggle'),
  blockDangerToggle: $('blockDangerToggle'),

  // 이력
  historyList:      $('historyList'),
};

const REACT_APP_BASE = 'http://localhost:5173';

// blocked/checking 페이지면 쿼리파라미터의 원본 URL 반환, 아니면 그대로
function extractRealUrl(url) {
  if (!url) return url;
  try {
    const parsed = new URL(url);
    if (url.startsWith(`${REACT_APP_BASE}/blocked`)) {
      return parsed.searchParams.get('url') || url;
    }
  } catch {}
  return url;
}

// ---- 레벨 설정 맵 ----
const LEVEL_CONFIG = {
  SAFE: {
    icon: '✓', cls: 'safe', label: 'prediction: safe', text: '안전',
    levelCls: 'safe'
  },
  SUSPICIOUS: {
    icon: '!', cls: 'warn', label: 'prediction: suspicious', text: '의심',
    levelCls: 'warn'
  },
  DANGER: {
    icon: '✕', cls: 'danger', label: 'prediction: phishing', text: '위험',
    levelCls: 'danger'
  }
};

let currentTabId = null;
let currentUrl = null;

// ============================================================
// 초기화
// ============================================================

async function init() {
  // 현재 탭 정보 로드
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab) {
    currentTabId = tab.id;
    // blocked 페이지면 쿼리파라미터에서 실제 원본 URL 추출
    const realUrl = extractRealUrl(tab.url);
    currentUrl = realUrl;
    displayUrl(realUrl);
  }

  // 현재 스캔 상태 요청
  chrome.runtime.sendMessage({ type: 'GET_CURRENT_STATUS' }, (resp) => {
    if (chrome.runtime.lastError) return;
    
    if (!resp) return;

    // 서비스워커가 내려준 url도 blocked면 실제 URL로 교정
    if (resp.url) {
      const realUrl = extractRealUrl(resp.url);
      currentUrl = realUrl;
      displayUrl(realUrl);
    }

    if (resp.isScanning) {
      showState('scanning');
    } else if (resp.result) {
      showResult(resp.result);
    } else {
      showState('idle');
    }
  });

  // 설정 로드
  await loadSettings();

  // 이벤트 바인딩
  bindEvents();

  // 백그라운드 메시지 수신
  chrome.runtime.onMessage.addListener(handleBackgroundMessage);
}

// ============================================================
// UI 표시 함수
// ============================================================

function displayUrl(url) {
  if (!url) {
    els.currentUrl.textContent = '감지 불가';
    return;
  }

  try {
    const parsed = new URL(url);
    els.currentUrl.textContent = parsed.hostname + parsed.pathname;
  } catch {
    els.currentUrl.textContent = url;
  }
}

function showState(state) {
  els.stateScanning.style.display = 'none';
  els.stateIdle.style.display     = 'none';
  els.stateError.style.display    = 'none';
  els.resultCard.style.display    = 'none';

  if (state === 'scanning') {
    els.stateScanning.style.display = 'flex';
  } else if (state === 'idle') {
    els.stateIdle.style.display = 'flex';
  } else if (state === 'error') {
    els.stateError.style.display = 'flex';
  } else if (state === 'result') {
    els.resultCard.style.display = 'block';
  }
}

function showResult(result) {
  const cfg = LEVEL_CONFIG[result.level] || LEVEL_CONFIG.SAFE;

  // 아이콘
  els.resultIcon.textContent = cfg.icon;
  els.resultIcon.className = `result-icon ${cfg.cls}`;

  // 레벨 텍스트
  els.resultLevel.textContent = cfg.text;
  els.resultLevel.className = `result-level ${cfg.levelCls}`;

  // 레이블
  els.resultLabel.textContent = cfg.label;

  // 안전 점수
  const safetyScore = result.safety_score ?? 0;
  els.safetyScoreVal.textContent = `${safetyScore}점`;
  els.safetyGauge.style.width = `${safetyScore}%`;

  // 위험 점수
  const riskPct = Math.round((result.risk_score ?? 0) * 100);
  els.riskScoreVal.textContent = `${riskPct}%`;
  els.riskGauge.style.width = `${riskPct}%`;

  // 탐지 이유
  if (result.rule_reasons) {
    els.reasonText.textContent = result.rule_reasons;
    els.reasonSection.style.display = 'block';
  } else {
    els.reasonSection.style.display = 'none';
  }

  showState('result');
}

function showError(msg) {
  els.errorMsg.textContent = msg || '오류가 발생했습니다';
  showState('error');
}

// ============================================================
// 이벤트 핸들러
// ============================================================

function bindEvents() {
  // 뷰 전환
  els.settingsBtn.addEventListener('click', () => switchView('settings'));
  els.historyBtn.addEventListener('click', () => {
    loadHistory();
    switchView('history');
  });
  els.backFromSettings.addEventListener('click', () => switchView('main'));
  els.backFromHistory.addEventListener('click', () => switchView('main'));

  // 재스캔
  els.rescanBtn.addEventListener('click', async () => {
    if (!currentUrl || !currentTabId) return;
    showState('scanning');
    chrome.runtime.sendMessage({
      type: 'RESCAN_URL',
      url: currentUrl,
      tabId: currentTabId
    }, (resp) => {
      if (chrome.runtime.lastError) return;
      if (resp?.result) showResult(resp.result);
      else if (resp?.error) showError(resp.error);
    });
  });

  // 토큰 저장
  els.saveTokenBtn.addEventListener('click', async () => {
    const token = els.tokenInput.value.trim();
    if (!token) {
      showTokenStatus('토큰을 입력하세요', 'err');
      return;
    }

    try {
      await chrome.storage.local.set({ jwt_token: token });
      showTokenStatus('저장되었습니다 ✓', 'ok');
    } catch {
      showTokenStatus('저장 실패', 'err');
    }
  });

  // 토큰 표시/숨기기
  els.toggleVis.addEventListener('click', () => {
    const isPass = els.tokenInput.type === 'password';
    els.tokenInput.type = isPass ? 'text' : 'password';
  });

  // 자동 스캔 토글
  els.autoScanToggle.addEventListener('change', async () => {
    await chrome.runtime.sendMessage({
      type: 'UPDATE_CONFIG',
      config: { autoScan: els.autoScanToggle.checked }
    });
  });

  // 위험 차단 토글
  els.blockDangerToggle.addEventListener('change', async () => {
    await chrome.runtime.sendMessage({
      type: 'UPDATE_CONFIG',
      config: { blockDanger: els.blockDangerToggle.checked }
    });
  });

  // 이력 삭제
  els.clearHistoryBtn.addEventListener('click', async () => {
    await chrome.storage.local.remove('scan_history');
    loadHistory();
  });
}

function switchView(view) {
  els.mainView.style.display    = view === 'main'     ? 'block' : 'none';
  els.settingsView.style.display = view === 'settings' ? 'block' : 'none';
  els.historyView.style.display  = view === 'history'  ? 'block' : 'none';
}

function showTokenStatus(msg, type) {
  els.tokenStatus.textContent = msg;
  els.tokenStatus.className = `token-status ${type}`;
  setTimeout(() => { els.tokenStatus.textContent = ''; }, 3000);
}

// ============================================================
// 백그라운드 메시지 처리
// ============================================================

function handleBackgroundMessage(message) {
  if (message.tabId !== currentTabId) return;

  switch (message.type) {
    case 'SCAN_STARTED':
      showState('scanning');
      break;
    case 'SCAN_RESULT':
      showResult(message.result);
      break;
    case 'SCAN_ERROR':
      showError(message.error);
      break;
  }
}

// ============================================================
// 설정 로드
// ============================================================

async function loadSettings() {
  try {
    const result = await chrome.storage.local.get(['jwt_token', 'user_config']);
    
    if (result.jwt_token) {
      els.tokenInput.value = result.jwt_token;
    }

    if (result.user_config) {
      els.autoScanToggle.checked    = result.user_config.autoScan    ?? true;
      els.blockDangerToggle.checked = result.user_config.blockDanger ?? true;
    }
  } catch (err) {
    console.error('loadSettings error:', err);
  }
}

// ============================================================
// 이력 로드 및 렌더링
// ============================================================

async function loadHistory() {
  try {
    const result = await chrome.storage.local.get('scan_history');
    const history = result.scan_history || [];

    if (history.length === 0) {
      els.historyList.innerHTML = '<div class="history-empty">스캔 이력이 없습니다</div>';
      return;
    }

    const dotClass = {
      SAFE: 'safe', SUSPICIOUS: 'warn', DANGER: 'danger'
    };

    els.historyList.innerHTML = history.map(entry => {
      const { url, result } = entry;
      const level = result?.level || 'SAFE';
      const cls = dotClass[level] || 'safe';
      let hostname = url;
      try { hostname = new URL(url).hostname; } catch {}

      return `
        <div class="history-item">
          <div class="history-dot ${cls}"></div>
          <div class="history-url" title="${url}">${hostname}</div>
          <div class="history-score ${cls}">${result?.safety_score ?? '--'}</div>
        </div>
      `;
    }).join('');
  } catch (err) {
    console.error('loadHistory error:', err);
  }
}

// ---- 시작 ----
init();