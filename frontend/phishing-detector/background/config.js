// ============================================================
// SafeLink 설정
// ============================================================

export const CONFIG = {
  // 백엔드 API 기본 URL (실제 서버 주소로 변경)
  API_BASE_URL: 'http://localhost:8001',

  // API 엔드포인트
  ENDPOINTS: {
    SCAN_URL: '/api/scan/url'
  },

  // 캐시 TTL (5분)
  CACHE_TTL_MS: 5 * 60 * 1000,

  // API 요청 타임아웃 (10초)
  REQUEST_TIMEOUT_MS: 10_000,

  // 위험 레벨 임계값
  RISK_THRESHOLDS: {
    SAFE: 30,       // safety_score >= 70
    SUSPICIOUS: 60  // safety_score < 70, >= 40
  }
};
