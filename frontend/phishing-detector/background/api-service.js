// ============================================================
// SafeLink API Service
// 백엔드 API 통신 모듈
// ============================================================

import { CONFIG } from './config.js';
import { StorageService } from './storage-service.js';

export const ApiService = {
  /**
   * URL 피싱 스캔 요청
   * @param {string} url - 스캔할 URL
   * @returns {Promise<ScanResult>}
   */
  async scanUrl(url) {
    const token = await StorageService.getToken();
    
    if (!token) {
      throw new Error('JWT 토큰이 설정되지 않았습니다. 확장 프로그램 설정에서 토큰을 입력해주세요.');
    }

    const safeToken = /[^\x00-\xFF]/.test(token)
      ? encodeURIComponent(token)
      : token;

    const apiUrl = `${CONFIG.API_BASE_URL}${CONFIG.ENDPOINTS.SCAN_URL}`;
    
    const controller = new AbortController();
    const timeoutId = setTimeout(
      () => controller.abort(),
      CONFIG.REQUEST_TIMEOUT_MS
    );

    try {
      console.log('[PhishGuard] Requesting:', apiUrl);
      console.log('[PhishGuard] Token:', token ? token.substring(0, 20) + '...' : 'NONE');
      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${safeToken}`
        },
        body: JSON.stringify({ url }),
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        const errorText = await response.text().catch(() => '');
        throw new Error(`API 오류 ${response.status}: ${errorText || response.statusText}`);
      }

      const data = await response.json();
      return this.normalizeResult(data);
    } catch (err) {
      clearTimeout(timeoutId);
      
      if (err.name === 'AbortError') {
        throw new Error('요청 시간이 초과되었습니다.');
      }
      
      throw err;
    }
  },

  /**
   * API 응답 정규화
   */
  normalizeResult(data) {
    return {
      id: data.id || null,
      level: data.level || 'SAFE',               // SAFE | SUSPICIOUS | DANGER
      safety_score: data.safety_score ?? 100,    // 0~100
      risk_score: data.risk_score ?? 0,          // 0~1
      prediction_label: data.prediction_label || 'safe', // safe | phishing
      rule_reasons: data.rule_reasons || '',
      scanned_at: Date.now()
    };
  }
};