import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse


def fetch_html(url: str) -> str | None:
    try:
        resp = requests.get(url, timeout=5)
        return resp.text
    except Exception:
        return None


def analyze_html(url: str, html: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    domain = urlparse(url).netloc
    is_https = url.startswith("https://")

    scripts = soup.find_all("script")
    script_text = " ".join(s.string or "" for s in scripts)

    # ── 시그널 추출 ──────────────────────────────────────────

    # 1. 로그인 폼 + 외부 도메인 action (필수 시그널 1)
    has_password_input = bool(soup.find("input", {"type": "password"}))
    external_form_action = False
    for form in soup.find_all("form"):
        action = form.get("action", "")
        if action in ("", "about:blank", "#"):
            if has_password_input:
                external_form_action = True
                break
        else:
            action_domain = urlparse(action).netloc
            if action_domain and action_domain != domain:
                external_form_action = True
                break
    strong_1 = has_password_input and external_form_action

    # 2. 비밀번호 폼 + SSL 없음 (필수 시그널 2)
    strong_2 = has_password_input and not is_https

    # 3. 숨겨진 iframe
    hidden_iframe = False
    for iframe in soup.find_all("iframe"):
        style = (iframe.get("style") or "").replace(" ", "")
        if (
            "display:none" in style
            or "visibility:hidden" in style
            or iframe.get("width") == "0"
            or iframe.get("height") == "0"
        ):
            hidden_iframe = True
            break

    # 4. 자동 리다이렉트
    redirect_patterns = [
        r"window\.location\s*=",
        r"window\.location\.href\s*=",
        r"window\.location\.replace\s*\(",
        r'meta[^>]+http-equiv=["\']refresh["\']',
    ]
    has_redirect = any(
        re.search(p, html, re.IGNORECASE) for p in redirect_patterns
    )

    # 5. 팝업 생성
    has_popup = bool(re.search(r"window\.open\s*\(", script_text, re.IGNORECASE))

    # 6. 외부 링크 비율
    links = soup.find_all("a", href=True)
    if links:
        external_count = sum(
            1 for a in links
            if urlparse(a["href"]).netloc and urlparse(a["href"]).netloc != domain
        )
        external_link_ratio = external_count / len(links)
    else:
        external_link_ratio = 0.0

    # 7. 텍스트 대비 이미지 비율
    text_len = len(soup.get_text(strip=True))
    img_count = len(soup.find_all("img"))
    text_to_img_ratio = img_count / (text_len / 100) if text_len > 0 else float("inf")

    # 8. Null 앵커 링크 비율
    null_hrefs = {"#", "javascript:void(0)", "javascript:;", ""}
    if links:
        null_count = sum(1 for a in links if a["href"] in null_hrefs)
        null_anchor_ratio = null_count / len(links)
    else:
        null_anchor_ratio = 0.0

    # 9. 금융정보 입력 필드
    financial_keywords = [
        "card", "cardnum", "card_number", "cvv", "cvc", "expiry",
        "카드", "카드번호", "유효기간",
        "account", "accountnum", "routing", "banknum",
        "계좌", "계좌번호",
        "ssn", "resident", "jumin",
        "주민", "주민번호",
    ]
    has_financial_input = False
    for tag in soup.find_all("input"):
        for attr in ("name", "placeholder", "id"):
            value = (tag.get(attr) or "").lower()
            if any(kw in value for kw in financial_keywords):
                has_financial_input = True
                break
        if has_financial_input:
            break

    # ── 점수 계산 ─────────────────────────────────────────────

    score = 0
    breakdown = {}

    if strong_1:
        return {
            "has_login_form": has_password_input,
            "external_form_action": external_form_action,
            "hidden_iframe": hidden_iframe,
            "has_redirect": has_redirect,
            "has_popup": has_popup,
            "external_link_ratio": round(external_link_ratio, 4),
            "text_to_img_ratio": round(text_to_img_ratio, 4),
            "null_anchor_ratio": round(null_anchor_ratio, 4),
            "has_financial_input": has_financial_input,
            "html_score": 40,
            "score_breakdown": {"login_form_external_action": 40},
        }

    if strong_2:
        score += 30
        breakdown["password_without_ssl"] = 30
    if hidden_iframe:
        score += 20
        breakdown["hidden_iframe"] = 20
    if has_redirect:
        score += 15
        breakdown["auto_redirect"] = 15
    if has_popup:
        score += 10
        breakdown["popup"] = 10
    if external_link_ratio >= 0.90:
        score += 30
        breakdown["external_link_ratio_90"] = 30
    elif external_link_ratio >= 0.70:
        score += 20
        breakdown["external_link_ratio_70"] = 20
    if text_len < 100 and img_count > 0:
        score += 25
        breakdown["image_only"] = 25
    elif text_len > 0 and text_to_img_ratio > 1.0:
        score += 15
        breakdown["high_image_text_ratio"] = 15
    if null_anchor_ratio >= 0.34:
        score += 15
        breakdown["null_anchor_ratio"] = 15
    if has_financial_input:
        score += 20
        breakdown["financial_input"] = 20

    html_score = min(score, 40)

    return {
        "has_login_form": has_password_input,
        "external_form_action": external_form_action,
        "hidden_iframe": hidden_iframe,
        "has_redirect": has_redirect,
        "has_popup": has_popup,
        "external_link_ratio": round(external_link_ratio, 4),
        "text_to_img_ratio": round(text_to_img_ratio, 4),
        "null_anchor_ratio": round(null_anchor_ratio, 4),
        "has_financial_input": has_financial_input,
        "html_score": html_score,
        "score_breakdown": breakdown,
    }
