import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app.services.html_analyzer import analyze_html


def _compute_final_score(url_score: int, html_score: int, html_breakdown: dict) -> tuple[int, str]:
    final_score = 100 - (url_score + html_score)

    if "login_form_external_action" in html_breakdown:
        return final_score, "DANGER"

    if final_score >= 80:
        level = "SAFE"
    elif final_score >= 50:
        level = "CAUTION"
    elif final_score >= 20:
        level = "WARNING"
    else:
        level = "DANGER"

    return final_score, level


# ── analyze_html 테스트 ───────────────────────────────────────

def test_strong1_early_return():
    """필수 시그널 1: 비번폼 + 외부 action → html_score=40, 조기 종료"""
    html = """
    <html><body>
    <form action="http://evil.com/steal">
      <input type="password" name="pw">
    </form>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert result["html_score"] == 40
    assert result["score_breakdown"] == {"login_form_external_action": 40}


def test_strong1_blank_action():
    """필수 시그널 1: 비번폼 + about:blank action → 외부 전송으로 간주"""
    html = """
    <html><body>
    <form action="about:blank">
      <input type="password" name="pw">
    </form>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert result["html_score"] == 40
    assert "login_form_external_action" in result["score_breakdown"]


def test_strong2_password_without_ssl():
    """필수 시그널 2: 비번폼 + HTTP → +30점"""
    html = """
    <html><body>
    <form action="/submit">
      <input type="password" name="pw">
    </form>
    </body></html>
    """
    result = analyze_html("http://example.com", html)
    assert "password_without_ssl" in result["score_breakdown"]
    assert result["score_breakdown"]["password_without_ssl"] == 30


def test_no_phishing_signals():
    """정상 페이지 → html_score=0"""
    html = """
    <html><body>
    <p>Hello world. This is a normal page with enough text content here.</p>
    <a href="/about">about</a>
    <a href="/contact">contact</a>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert result["html_score"] == 0
    assert result["score_breakdown"] == {}


def test_hidden_iframe():
    """숨겨진 iframe → +20점"""
    html = """
    <html><body>
    <iframe style="display:none" src="http://evil.com"></iframe>
    <p>normal content here with enough text</p>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert "hidden_iframe" in result["score_breakdown"]
    assert result["score_breakdown"]["hidden_iframe"] == 20


def test_null_anchor_ratio():
    """Null 앵커 비율 34% 이상 → +15점"""
    html = """
    <html><body>
    <a href="#">null1</a>
    <a href="#">null2</a>
    <a href="#">null3</a>
    <a href="https://example.com">real</a>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert result["null_anchor_ratio"] == 0.75
    assert "null_anchor_ratio" in result["score_breakdown"]
    assert result["score_breakdown"]["null_anchor_ratio"] == 15


def test_financial_input():
    """금융정보 입력 필드 → +20점"""
    html = """
    <html><body>
    <form action="/pay">
      <input type="text" name="cardnum" placeholder="카드번호">
    </form>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert result["has_financial_input"] is True
    assert "financial_input" in result["score_breakdown"]
    assert result["score_breakdown"]["financial_input"] == 20


def test_html_score_cap():
    """점수 합산이 40점 초과해도 html_score는 40점 캡"""
    html = """
    <html><body>
    <form action="/submit">
      <input type="password" name="pw">
      <input type="text" name="cardnum">
    </form>
    <iframe style="display:none" src="http://evil.com"></iframe>
    </body></html>
    """
    result = analyze_html("http://example.com", html)
    assert result["html_score"] <= 40


def test_external_link_ratio_high():
    """외부 링크 90% 이상 → +30점"""
    html = """
    <html><body>
    <a href="http://other1.com">1</a>
    <a href="http://other2.com">2</a>
    <a href="http://other3.com">3</a>
    <a href="http://other4.com">4</a>
    <a href="http://other5.com">5</a>
    <a href="http://other6.com">6</a>
    <a href="http://other7.com">7</a>
    <a href="http://other8.com">8</a>
    <a href="http://other9.com">9</a>
    <a href="https://example.com">internal</a>
    </body></html>
    """
    result = analyze_html("https://example.com", html)
    assert "external_link_ratio_90" in result["score_breakdown"]
    assert result["score_breakdown"]["external_link_ratio_90"] == 30


# ── _compute_final_score 테스트 ──────────────────────────────

def test_compute_low():
    fs, rl = _compute_final_score(20, 0, {})
    assert fs == 80 and rl == "SAFE"


def test_compute_medium():
    fs, rl = _compute_final_score(30, 15, {})
    assert fs == 55 and rl == "CAUTION"


def test_compute_high_by_score():
    fs, rl = _compute_final_score(50, 25, {})
    assert fs == 25 and rl == "WARNING"


def test_compute_high_by_boundary():
    fs, rl = _compute_final_score(60, 10, {})
    assert fs == 30 and rl == "WARNING"


def test_compute_high_by_strong1():
    """점수 무관하게 필수 시그널 1 있으면 DANGER"""
    _, rl = _compute_final_score(20, 10, {"login_form_external_action": 40})
    assert rl == "DANGER"


def test_compute_fallback():
    """HTML 수집 실패 시 html_score=0"""
    fs, rl = _compute_final_score(50, 0, {})
    assert fs == 50 and rl == "CAUTION"


# ── 실제 URL 테스트 (네트워크 필요) ─────────────────────────

from app.services.html_analyzer import fetch_html
import requests

_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
}


def fetch_html_browser(url: str) -> str | None:
    try:
        resp = requests.get(url, headers=_BROWSER_HEADERS, timeout=10)
        return resp.text
    except Exception:
        return None


EXPECTED_KEYS = {
    "has_login_form", "external_form_action", "hidden_iframe",
    "has_redirect", "has_popup", "external_link_ratio",
    "text_to_img_ratio", "null_anchor_ratio", "has_financial_input",
    "html_score", "score_breakdown",
}

def test_real_url_google():
    """google.com: HTML 수집 성공 + 응답 구조 검증 + html_score 낮음"""
    html = fetch_html("https://www.google.com")
    assert html is not None, "HTML 수집 실패"
    result = analyze_html("https://www.google.com", html)
    assert EXPECTED_KEYS == result.keys()
    assert 0 <= result["html_score"] <= 40
    assert result["html_score"] < 30, f"google html_score 너무 높음: {result['html_score']}"


def test_real_url_naver():
    """naver.com: HTML 수집 성공 + 응답 구조 검증 + html_score 낮음"""
    html = fetch_html("https://www.naver.com")
    assert html is not None, "HTML 수집 실패"
    result = analyze_html("https://www.naver.com", html)
    assert EXPECTED_KEYS == result.keys()
    assert 0 <= result["html_score"] <= 40
    assert result["html_score"] < 30, f"naver html_score 너무 높음: {result['html_score']}"


def test_real_url_fetch_fail():
    """존재하지 않는 URL: fetch_html이 None 반환"""
    html = fetch_html("https://this-domain-does-not-exist-xyz123.com")
    assert html is None


def test_real_url_custom():
    """TEST_URL 환경변수로 직접 URL 지정
    실행: TEST_URL=https://example.com python -m pytest tests/test_html_logic.py::test_real_url_custom -v -s
    """
    url = os.environ.get("TEST_URL")
    if not url:
        pytest.skip("TEST_URL 환경변수가 없습니다")

    print(f"\n[URL] {url}")
    html = fetch_html_browser(url)
    assert html is not None, "HTML 수집 실패"
    print(f"HTML 수집 완료 ({len(html):,} bytes)")

    result = analyze_html(url, html)
    print(f"html_score     : {result['html_score']} / 40")
    print(f"score_breakdown: {result['score_breakdown']}")
    print(f"external_link  : {result['external_link_ratio']:.1%}")
    print(f"null_anchor    : {result['null_anchor_ratio']:.1%}")
    print(f"financial_input: {result['has_financial_input']}")

    assert EXPECTED_KEYS == result.keys()
    assert 0 <= result["html_score"] <= 40
