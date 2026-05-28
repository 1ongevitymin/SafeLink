#!/usr/bin/env python3
"""
policy_provider.py

DB 기반 정책 조회 전용 모듈.

AI 파이프라인(run_full_pipeline / predict_url)은 이 모듈을 통해서만
whitelist / blacklist 정책을 조회한다.
DB 세부 구현(ORM, 쿼리)은 이 파일 내부에 격리되며,
호출자는 get_policy_match(url) 하나만 사용한다.

캐시 전략:
  - 인메모리 TTL 캐시 (기본 30초)
  - exact match (등록된 전체 URL 문자열)
  - domain match (등록된 도메인이 대상 URL의 host와 일치)

DB 연결 설정 (환경변수):
  DB_ENABLED   : DB 사용 여부 (기본 true). false 시 CSV fallback
  DB_HOST      : DB 호스트 (기본 localhost)
  DB_PORT      : DB 포트 (기본 5432, PostgreSQL 기준)
  DB_NAME      : DB 이름 (기본 safelink)
  DB_USER      : DB 사용자
  DB_PASSWORD  : DB 비밀번호
  POLICY_TABLE : 정책 테이블명 (기본 url_policies)
  POLICY_CACHE_TTL : 캐시 TTL 초 (기본 30)

반환 형식:
  매칭 시:
    {
        "policy_type": "blacklist" | "whitelist",
        "pattern":     "pl-bdb.cfd",
        "match_mode":  "exact" | "domain",
    }
  미매칭 시: None
"""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)
from dotenv import load_dotenv
load_dotenv()

# ---------------------------------------------------------------------------
# 설정 (환경변수 우선, 기본값 fallback)
# ---------------------------------------------------------------------------

_DB_ENABLED: bool = os.environ.get("DB_ENABLED", "true").lower() not in ("false", "0", "no")
_DATABASE_URL: str = os.environ.get("DATABASE_URL", "")
_DB_HOST: str = os.environ.get("DB_HOST", "localhost")
_DB_PORT: int = int(os.environ.get("DB_PORT", "5432"))
_DB_NAME: str = os.environ.get("DB_NAME", "safelink")
_DB_USER: str = os.environ.get("DB_USER", "safelink_user")
_DB_PASSWORD: str = os.environ.get("DB_PASSWORD", "")
_TABLE_NAME: str = os.environ.get("POLICY_TABLE", "url_policies")
_CACHE_TTL: int = int(os.environ.get("POLICY_CACHE_TTL", "30"))

# ---------------------------------------------------------------------------
# TTL 인메모리 캐시
# ---------------------------------------------------------------------------

_cache: Dict[str, tuple] = {}  # key → (value, expire_at)
_MISS_SENTINEL = object()       # 캐시된 None(미매칭)과 캐시 미존재를 구분


def _cache_get(key: str):
    """캐시 조회. 미존재 → _MISS_SENTINEL, 캐시된 None(미매칭) → None."""
    entry = _cache.get(key)
    if entry is None:
        return _MISS_SENTINEL
    value, expire_at = entry
    if time.monotonic() > expire_at:
        _cache.pop(key, None)
        return _MISS_SENTINEL
    return value


def _cache_set(key: str, value: Optional[Dict]) -> None:
    _cache[key] = (value, time.monotonic() + _CACHE_TTL)


# ---------------------------------------------------------------------------
# 헬퍼 — URL에서 host 추출
# ---------------------------------------------------------------------------

def _extract_host(url: str) -> str:
    """URL에서 www.를 제거한 host를 반환. 파싱 실패 시 빈 문자열."""
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = (parsed.hostname or "").lower().strip()
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# DB 조회
# ---------------------------------------------------------------------------

def _query_db(url: str, host: str) -> Optional[Dict]:
    """
    DB url_policies 테이블에서 exact / domain 매칭 수행.

    테이블 스키마 예시:
      CREATE TABLE url_policies (
          id          SERIAL PRIMARY KEY,
          pattern     TEXT NOT NULL,
          policy_type VARCHAR(16) NOT NULL,   -- 'blacklist' | 'whitelist'
          is_active   BOOLEAN DEFAULT TRUE,
          created_at  TIMESTAMP DEFAULT NOW(),
          updated_at  TIMESTAMP DEFAULT NOW()
      );
      CREATE INDEX idx_url_policies_pattern ON url_policies(pattern);

    우선순위: blacklist > whitelist (동일 패턴 양쪽 등록 시 blacklist 우선)
    """
    try:
        import psycopg2  # type: ignore
    except ImportError:
        logger.debug("psycopg2 미설치 — DB 정책 조회 생략 (CSV fallback 사용)")
        return None

    conn = None
    try:
        if _DATABASE_URL:
            conn = psycopg2.connect(
            _DATABASE_URL,
            connect_timeout=2,
            )
        else:
            conn = psycopg2.connect(
                host=_DB_HOST,
                port=_DB_PORT,
                dbname=_DB_NAME,
                user=_DB_USER,
                password=_DB_PASSWORD,
                connect_timeout=2,
            )

        
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT pattern, policy_type
                FROM {_TABLE_NAME}
                WHERE is_active = TRUE
                  AND (pattern = %s OR pattern = %s)
                ORDER BY
                  CASE WHEN policy_type = 'blacklist' THEN 0 ELSE 1 END,
                  LENGTH(pattern) DESC
                LIMIT 1
                """,
                (url, host),
            )
            row = cur.fetchone()
            if row:
                pattern, policy_type = row
                return {
                    "policy_type": policy_type,
                    "pattern": pattern,
                    "match_mode": "exact" if pattern == url else "domain",
                }
        return None

    except Exception as exc:
        logger.warning("DB 정책 조회 실패: %s — CSV fallback으로 전환", exc)
        return None

    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 공개 API
# ---------------------------------------------------------------------------

def get_policy_match(url: str) -> Optional[Dict]:
    """
    URL에 대한 DB 정책 매칭 결과를 반환한다.

    DB_ENABLED=false 이거나 DB 연결 실패 시 None을 반환하며,
    호출자(run_full_pipeline)는 None을 받으면 기존 CSV 기반 로직으로 fallback한다.

    Returns:
        매칭 시 {"policy_type": ..., "pattern": ..., "match_mode": ...}
        미매칭 또는 DB 비활성화 시 None
    """
    key = f"policy:{url}"

    cached = _cache_get(key)
    if cached is not _MISS_SENTINEL:
        return cached  # 캐시 히트 (None 포함)

    if not _DB_ENABLED:
        _cache_set(key, None)
        return None

    host = _extract_host(url)
    result = _query_db(url, host)
    _cache_set(key, result)
    return result


def policy_match_to_pipeline_result(url: str, match: Dict) -> Dict:
    """
    get_policy_match() 반환값을 파이프라인 공통 반환 형식으로 변환한다.

    문서 2번 §5 반환 형식 규격 준수:
      blacklist → safety_score=0,   level=DANGER, label=phishing
      whitelist → safety_score=100, level=SAFE,   label=legitimate
    """
    policy_type = match.get("policy_type", "")

    if policy_type == "blacklist":
        return {
            "url": url,
            "input_url": url,
            "label": "phishing",
            "safety_score": 0,
            "level": "DANGER",
            "final_probability": 1.0,
            "base_probability": 1.0,
            "rule_reasons": "policy_blacklist",
            "model_version": "policy-db-v1",
            "is_lookalike": False,
            "lookalike_brand": "",
            "lookalike_similarity": 0.0,
            "lookalike_reason": "",
            "applied_penalties": "policy_blacklist",
            "applied_bonuses": "",
            "score_breakdown": '{"instant": "policy_blacklist"}',
        }

    if policy_type == "whitelist":
        return {
            "url": url,
            "input_url": url,
            "label": "legitimate",
            "safety_score": 100,
            "level": "SAFE",
            "final_probability": 0.0,
            "base_probability": 0.0,
            "rule_reasons": "policy_whitelist",
            "model_version": "policy-db-v1",
            "is_lookalike": False,
            "lookalike_brand": "",
            "lookalike_similarity": 0.0,
            "lookalike_reason": "",
            "applied_penalties": "",
            "applied_bonuses": "policy_whitelist",
            "score_breakdown": '{"instant": "policy_whitelist"}',
        }

    logger.warning("알 수 없는 policy_type: %s (url=%s)", policy_type, url)
    return {}


def clear_cache() -> None:
    """캐시 전체 초기화 — 테스트 또는 관리자 정책 즉시 반영 시 호출."""
    _cache.clear()