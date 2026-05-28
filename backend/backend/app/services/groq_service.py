"""
app/services/groq_service.py

Groq API를 사용해 URL 스캔 결과를 자연어 리포트로 변환합니다.
"""
import logging
from typing import Optional

from groq import Groq

from app.core.config import settings

logger = logging.getLogger(__name__)

# 등급별 첫 문장 고정 (LLM이 판단하지 않도록)
LEVEL_INTRO = {
    "SAFE":    "이 사이트는 안전한 것으로 확인되었습니다.",
    "CAUTION": "이 사이트에서 일부 주의가 필요한 요소가 발견되었습니다.",
    "WARNING": "이 사이트는 위험할 수 있어 주의가 필요합니다.",
    "DANGER":  "이 사이트는 피싱 사이트로 의심됩니다.",
}

# WHITLIST/BLACKLIST 문장 고정
WHITELIST_REPORT = (
    "이 사이트는 안전한 것으로 확인되었습니다. "
    "SafeLink에서 신뢰할 수 있는 사이트로 검증된 곳으로, "
    "해당 사이트는 정상적으로 운영되는 공식 사이트입니다. "
    "다만 인터넷을 이용할 때는 항상 주소창의 URL을 한 번 더 확인하는 습관을 가지시는 것이 좋습니다. "
    "안심하고 이용하셔도 됩니다."
)

BLACKLIST_REPORT = (
    "이 사이트는 위험한 것으로 확인되었습니다. "
    "SafeLink에서 위험 사이트로 등록된 곳으로, "
    "과거에 피싱, 사기, 악성코드 유포 등의 이유로 신고된 이력이 있습니다. "
    "이 사이트에 접속하면 개인정보나 금융 정보가 노출될 수 있습니다. "
    "해당 사이트는 이용하지 않으시길 강력히 권장합니다."
)

# 등급별 마지막 권고 문장 고정
LEVEL_OUTRO = {
    "SAFE":    "안심하고 이용하셔도 됩니다.",
    "CAUTION": "주소를 다시 한번 확인하신 후 이용하시길 권장합니다.",
    "WARNING": "개인정보나 비밀번호 입력은 자제하시길 권장합니다.",
    "DANGER":  "해당 사이트는 이용하지 않으시길 강력히 권장합니다.",
}

# HTML 신호 한국어 설명
HTML_SIGNAL_MAP = {
    "login_form_external_action": "로그인 정보가 외부 서버로 전송되도록 설계되어 있음",
    "hidden_iframe": "사용자 눈에 보이지 않는 숨겨진 창이 삽입되어 있음",
    "password_form_http": "비밀번호가 암호화 없이 전송됨",
    "financial_input": "카드번호·계좌번호 입력창이 존재함",
    "external_links_90": "링크의 90% 이상이 외부 사이트로 연결됨",
    "external_links_70": "링크의 70% 이상이 외부 사이트로 연결됨",
    "image_only": "텍스트 없이 이미지만으로 구성된 페이지",
    "text_image_ratio": "이미지 비율이 비정상적으로 높음",
    "auto_redirect": "접속 시 자동으로 다른 페이지로 이동됨",
    "null_anchor": "작동하지 않는 링크가 다수 존재함",
    "popup": "팝업창 코드가 존재함",
}

# rule_reasons 키워드 한국어 설명
RULE_REASON_MAP = {
    "policy_whitelist": "신뢰할 수 있는 사이트 목록에 등록된 사이트",
    "policy_blacklist": "위험 사이트 목록에 등록된 사이트",
    "brand_mismatch": "실제 브랜드 사이트 주소와 다른 가짜 주소",
    "external_redirect": "외부 사이트로 강제 이동하는 구조",
    "lookalike": "유명 사이트와 매우 유사한 가짜 주소",
    "Lookalike": "유명 사이트와 매우 유사한 가짜 주소",
    "SSL unavailable": "보안 연결이 적용되어 있지 않음",
    "SSL expired": "보안 인증서가 만료됨",
    "SSL expires soon": "보안 인증서가 곧 만료될 예정",
    "No MX record": "정상적인 서버가 확인되지 않음",
    "No NS record": "정상적인 서버가 확인되지 않음",
    "No A record": "정상적인 서버가 확인되지 않음",
    "DNS unavailable": "실제로 운영 중인 서버가 확인되지 않음",
    "Private IP detected": "내부 IP 주소 사용 중",
}


def _parse_rule_reasons(reason_str: str) -> list[str]:
    """rule_reasons 문자열을 파싱해 한국어 설명 리스트로 변환합니다."""
    if not reason_str:
        return []

    results = []
    parts = [p.strip() for p in reason_str.split("|")]

    for part in parts:
        if part.startswith("Safety Score:"):
            continue
        if part.startswith("Level:"):
            continue
        if part.startswith("Final Probability:"):
            continue
        if part.startswith("Base Probability:"):
            continue

        if part.startswith("Rules:"):
            key = part.replace("Rules:", "").strip()
            if key in RULE_REASON_MAP:
                results.append(RULE_REASON_MAP[key])
            else:
                results.append(key)
            continue

        if part.startswith("Lookalike:"):
            brand = part.replace("Lookalike:", "").strip()
            results.append(f"{brand} 공식 사이트와 매우 유사한 가짜 주소")
            continue

        if part.startswith("SSL Features:"):
            detail = part.replace("SSL Features:", "").strip()
            mapped = RULE_REASON_MAP.get(detail, detail)
            results.append(mapped)
            continue

        if part.startswith("DNS Features:"):
            detail = part.replace("DNS Features:", "").strip()
            sub_parts = [s.strip() for s in detail.split(",")]
            for sp in sub_parts:
                mapped = RULE_REASON_MAP.get(sp, sp)
                results.append(mapped)
            continue

        mapped = RULE_REASON_MAP.get(part, None)
        if mapped:
            results.append(mapped)

    return results


def _build_prompt(scan_data: dict, html_data: Optional[dict]) -> str:
    """스캔 데이터를 기반으로 프롬프트를 구성합니다."""
    url = scan_data.get("url", "알 수 없음")
    safety_score = scan_data.get("safety_score")
    level = scan_data.get("level", "UNKNOWN")
    final_probability = scan_data.get("final_probability")
    rule_reasons = scan_data.get("reason", "") or ""

    domain_age_days = scan_data.get("domain_age_days")
    is_new_domain = scan_data.get("is_new_domain")
    dns_available = scan_data.get("dns_available")
    ssl_available = scan_data.get("ssl_available")
    ssl_is_expired = scan_data.get("ssl_is_expired")
    ssl_is_lets_encrypt = scan_data.get("ssl_is_lets_encrypt")
    safe_browsing_hit = scan_data.get("safe_browsing_hit", False)
    safe_browsing_threats = scan_data.get("safe_browsing_threats")

    html_score = html_data.get("html_score", 0) if html_data else 0
    html_breakdown = html_data.get("score_breakdown", {}) if html_data else {}

    parsed_reasons = _parse_rule_reasons(rule_reasons)
    intro = LEVEL_INTRO.get(level, "이 사이트의 안전 여부를 확인하였습니다.")
    outro = LEVEL_OUTRO.get(level, "이용 시 주의하시길 권장합니다.")

    lines = [
        f"URL: {url}",
        f"위험 등급: {level}",
    ]

    if safety_score is not None:
        lines.append(f"안전 점수: {safety_score}/100")
    if final_probability is not None:
        lines.append(f"피싱 확률: {round(final_probability * 100, 1)}%")

    # 판단 근거 — policy_whitelist면 설명 불필요하므로 제외
    meaningful_reasons = [r for r in parsed_reasons if "whitelist" not in r and "목록에 등록" not in r]
    if meaningful_reasons:
        lines.append("")
        lines.append("판단 근거 (이 내용을 쉽게 풀어서 설명하세요):")
        for r in meaningful_reasons:
            lines.append(f"- {r}")
    elif parsed_reasons:
        # whitelist/blacklist만 있는 경우 — 등록 이유로만 설명
        lines.append("")
        lines.append("판단 근거:")
        for r in parsed_reasons:
            lines.append(f"- {r}")

    if domain_age_days is not None:
        lines.append(f"도메인 생성된 지: {domain_age_days}일")
    if is_new_domain is not None:
        lines.append(f"신규 도메인: {'예' if is_new_domain else '아니오'}")
    if dns_available is not None:
        lines.append(f"서버 확인: {'가능' if dns_available else '불가'}")
    if ssl_available is not None:
        lines.append(f"보안 연결: {'있음' if ssl_available else '없음'}")
    if ssl_is_expired is not None:
        lines.append(f"보안 인증서: {'만료됨' if ssl_is_expired else '유효'}")
    if ssl_is_lets_encrypt is not None:
        lines.append(f"무료 인증서 사용: {'예' if ssl_is_lets_encrypt else '아니오'}")

    if safe_browsing_hit:
        lines.append("구글 위험 사이트 등록: 예")
        if safe_browsing_threats:
            lines.append(f"위협 유형: {safe_browsing_threats}")

    if html_data and html_score > 0:
        detected = [
            HTML_SIGNAL_MAP.get(signal, signal)
            for signal, score in html_breakdown.items()
            if score > 0
        ]
        if detected:
            lines.append("")
            lines.append("페이지 내 이상 징후:")
            for d in detected:
                lines.append(f"- {d}")

    return "\n".join(lines)


def generate_report(scan_data: dict, html_data: Optional[dict] = None) -> Optional[str]:
    """
    Groq API를 호출해 자연어 리포트를 생성합니다.

    Args:
        scan_data: url_analysis dict
        html_data: html_analysis dict (없으면 None)

    Returns:
        생성된 리포트 문자열, 실패 시 None
    """
    if not settings.GROQ_REPORT_ENABLED:
        logger.info("Groq 리포트 기능이 비활성화되어 있습니다.")
        return None

    if not settings.GROQ_API_KEY:
        logger.warning("GROQ_API_KEY가 설정되지 않았습니다.")
        return None

    try:
        reason = scan_data.get("reason", "") or ""
        level = scan_data.get("level", "UNKNOWN")

        if "policy_whitelist" in reason:
            return WHITELIST_REPORT

        if "policy_blacklist" in reason:
            return BLACKLIST_REPORT
            
        client = Groq(api_key=settings.GROQ_API_KEY)

        data_section = _build_prompt(scan_data, html_data)

        response = client.chat.completions.create(
            model=settings.GROQ_MODEL,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "당신은 인터넷 사기 피해를 막아주는 보안 도우미입니다. "
                        "아래 URL 분석 결과를 보고, 인터넷을 잘 모르는 일반인도 쉽게 이해할 수 있는 보안 안내문을 작성하세요. "
                        "\n"
                        "[반드시 지킬 규칙] "
                        "- 왜 그런 판정이 나왔는지 이유를 1~2가지 일반인이 이해하기 쉽게 설명하세요. "
                        "- 첫 문장과 마지막 문장은 별도로 추가되므로 직접 쓰지 마세요. "
                        "- 권고 문장(~하시길 권장합니다 등)으로 끝내지 마세요. "
                        "- 중간에는 왜 그런 판정이 나왔는지 이유를 1~2가지 일반인이 이해하기 쉽게 설명하세요. "
                        "- 데이터에 없는 내용은 절대 언급하지 마세요. 없으면 그냥 없는 겁니다. 추측하거나 만들어내지 마세요. "
                        "- SSL, DNS, WHOIS, iframe, 이메일 서버, 네임서버 같은 기술 용어를 그대로 쓰지 마세요. "
                        "- 기술 용어 대신 '실제로 운영 중인 서버가 확인되지 않았습니다', '암호화 없이 정보가 전송됩니다' 처럼 쉽게 표현하세요. "
                        "- 명령형(~하세요) 대신 권고형(~하시길 권장합니다)을 사용하세요. "
                        "- 전체 3~4문장, 200~350자로 작성하세요. "
                        "- 마크다운 없이 자연스러운 문장으로 작성하세요."
                    ),
                },
                {
                    "role": "user",
                    "content": data_section,
                },
            ],
            max_tokens=1024,
            temperature=0.3,
        )

        level = scan_data.get("level", "UNKNOWN")
        intro = LEVEL_INTRO.get(level, "이 사이트의 안전 여부를 확인하였습니다.")
        outro = LEVEL_OUTRO.get(level, "이용 시 주의하시길 권장합니다.")
        middle = response.choices[0].message.content.strip()
        report = f"{intro} {middle} {outro}"
        logger.info("Groq 리포트 생성 완료 (%d자)", len(report))
        return report

    except Exception as e:
        logger.error("Groq 리포트 생성 실패: %s", str(e))
        return None