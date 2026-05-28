// ============================================================
// SafeLink Storage Service
// chrome.storage.local 래퍼
// ============================================================

const KEYS = {
  TOKEN: 'jwt_token',
  SCAN_HISTORY: 'scan_history',
  CONFIG: 'user_config'
};

const MAX_HISTORY = 50;

export const StorageService = {
  // ---- 토큰 ----
  async getToken() {
    const result = await chrome.storage.local.get(KEYS.TOKEN);
    return result[KEYS.TOKEN] || null;
  },

  async saveToken(token) {
    await chrome.storage.local.set({ [KEYS.TOKEN]: token });
  },

  async clearToken() {
    await chrome.storage.local.remove(KEYS.TOKEN);
  },

  // ---- 스캔 이력 ----
  async getScanHistory() {
    const result = await chrome.storage.local.get(KEYS.SCAN_HISTORY);
    return result[KEYS.SCAN_HISTORY] || [];
  },

  async addScanHistory(entry) {
    const history = await this.getScanHistory();
    
    // 동일 URL 중복 제거
    const filtered = history.filter(h => h.url !== entry.url);
    
    // 최신순으로 추가, 최대 개수 유지
    const updated = [entry, ...filtered].slice(0, MAX_HISTORY);
    
    await chrome.storage.local.set({ [KEYS.SCAN_HISTORY]: updated });
  },

  async clearHistory() {
    await chrome.storage.local.remove(KEYS.SCAN_HISTORY);
  },

  // ---- 사용자 설정 ----
  async getConfig() {
    const result = await chrome.storage.local.get(KEYS.CONFIG);
    return result[KEYS.CONFIG] || {
      autoScan: true,
      showBadge: true,
      blockDanger: true
    };
  },

  async saveConfig(config) {
    const existing = await this.getConfig();
    await chrome.storage.local.set({
      [KEYS.CONFIG]: { ...existing, ...config }
    });
  }
};
