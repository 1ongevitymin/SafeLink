import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user, get_optional_user
from app.db.database import get_db
from app.models.scan_result import ScanResult
from app.models.user import User
from app.schemas.scan import URLScanRequest, URLScanResponse
from app.services.url_normalizer import normalize_url
from app.services.url_analyzer import analyze_url
from app.services.html_analyzer import fetch_html, analyze_html
from app.services.groq_service import generate_report
from app.services.url_resolver import resolve_url
from app.services.email_service import send_html_email

router = APIRouter(prefix="/scan", tags=["Scan"])


def _compute_final_score(
    url_score: int,
    html_score: int,
    html_breakdown: dict
) -> tuple[int, str]:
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


def _is_unresolved_shortener(
    normalized: str,
    final_url: str,
    resolved: dict
) -> bool:
    return (
        resolved.get("is_shortened")
        or "buly.kr" in normalized
    ) and (
        resolved.get("resolve_failed")
        or resolved.get("redirect_count", 0) == 0
        or final_url == normalized
    )


def _can_access_scan(scan: ScanResult, current_user: User | None) -> bool:
    if scan.user_id is None:
        return True

    if current_user is None:
        return False

    return scan.user_id == current_user.id


@router.post("/url", response_model=URLScanResponse)
def scan_url(
    request: URLScanRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user)
):
    try:
        normalized = normalize_url(request.url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    resolved = resolve_url(normalized)
    final_url = resolved["final_url"]

    analysis = analyze_url(final_url, db)

    unresolved_shortener = _is_unresolved_shortener(
        normalized,
        final_url,
        resolved
    )

    if unresolved_shortener:
        analysis["prediction_label"] = "suspicious"
        analysis["risk_score"] = max(
            float(analysis.get("risk_score", 0)),
            0.7
        )
        analysis["level"] = "WARNING"
        analysis["safety_score"] = min(
            int(analysis.get("safety_score", 50)),
            40
        )

        analysis["model_version"] = "shortener-guard-v1"
        analysis["rule_reasons"] = "shortened_url_unresolved"
        analysis["reason"] = (
            "Shortened URL could not be resolved. "
            "Whitelist result ignored for security."
        )

    html = fetch_html(final_url)

    if html:
        html_result = analyze_html(final_url, html)
        html_score = html_result["html_score"]
        html_available = True
    else:
        html_result = None
        html_score = 0
        html_available = False

    url_score = analysis.get("url_score", 0)

    if unresolved_shortener:
        url_score = max(url_score, 60)

    final_score, risk_level = _compute_final_score(
        url_score,
        html_score,
        (html_result or {}).get("score_breakdown", {})
    )

    scan_result = ScanResult(
        user_id=current_user.id if current_user else None,
        url=request.url,
        normalized_url=normalized,

        final_url=final_url,
        is_redirected=resolved.get("is_redirected", False),
        redirect_count=resolved.get("redirect_count", 0),
        redirect_chain=json.dumps(
            resolved.get("redirect_chain", []),
            ensure_ascii=False
        ),
        resolver_duration_ms=resolved.get("resolver_duration_ms"),
        resolver_status_code=resolved.get("resolver_status_code"),
        resolver_error=resolved.get("resolver_error"),

        is_shortened=resolved.get("is_shortened", False),
        resolve_failed=resolved.get("resolve_failed", False),

        prediction_label=analysis.get("prediction_label"),
        risk_score=analysis.get("risk_score"),
        reason=analysis.get("reason"),
        model_version=analysis.get("model_version"),

        safety_score=analysis.get("safety_score"),
        level=analysis.get("level"),
        final_probability=analysis.get("final_probability"),
        base_probability=analysis.get("base_probability"),
        rule_reasons=analysis.get("rule_reasons"),

        analysis_duration_ms=analysis.get("analysis_duration_ms"),

        whois_duration_ms=analysis.get("whois_duration_ms"),
        whois_available=analysis.get("whois_available", False),
        whois_cache_hit=analysis.get("whois_cache_hit", False),
        domain_age_days=analysis.get("domain_age_days"),
        is_new_domain=analysis.get("is_new_domain"),

        dns_duration_ms=analysis.get("dns_duration_ms"),
        dns_available=analysis.get("dns_available", False),
        dns_cache_hit=analysis.get("dns_cache_hit", False),
        has_mx=analysis.get("has_mx"),
        mx_count=analysis.get("mx_count"),
        ns_count=analysis.get("ns_count"),
        a_count=analysis.get("a_count"),
        ip_count=analysis.get("ip_count"),
        resolved_ip=analysis.get("resolved_ip"),
        is_private_ip=analysis.get("is_private_ip"),

        ssl_duration_ms=analysis.get("ssl_duration_ms"),
        ssl_available=analysis.get("ssl_available", False),
        ssl_cache_hit=analysis.get("ssl_cache_hit", False),
        ssl_issuer=analysis.get("ssl_issuer"),
        ssl_subject=analysis.get("ssl_subject"),
        ssl_valid_days=analysis.get("ssl_valid_days"),
        ssl_days_until_expiry=analysis.get("ssl_days_until_expiry"),
        ssl_is_expired=analysis.get("ssl_is_expired"),
        ssl_is_lets_encrypt=analysis.get("ssl_is_lets_encrypt"),

        safe_browsing_hit=analysis.get("safe_browsing_hit", False),
        safe_browsing_threats=analysis.get("safe_browsing_threats"),
        safe_browsing_available=analysis.get("safe_browsing_available", False),
        safe_browsing_duration_ms=analysis.get("safe_browsing_duration_ms"),
    )

    db.add(scan_result)
    db.commit()
    db.refresh(scan_result)

    response_data = scan_result.__dict__.copy()
    response_data["redirect_chain"] = resolved.get("redirect_chain", [])

    response = URLScanResponse.model_validate(response_data)
    response.url_score = url_score
    response.html_score = html_score
    response.final_score = final_score
    response.risk_level = risk_level
    response.html_analysis = html_result
    response.html_available = html_available

    return response


@router.post("/analyze/detail")
def analyze_detail(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user)
):
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found")

    if not _can_access_scan(scan, current_user):
        raise HTTPException(status_code=403, detail="Access denied")

    url_analysis = {
        "prediction_label": scan.prediction_label,
        "risk_score": scan.risk_score,
        "safety_score": scan.safety_score,
        "level": scan.level,
        "final_probability": scan.final_probability,
        "base_probability": scan.base_probability,
        "reason": scan.rule_reasons or scan.reason,

        "final_url": scan.final_url,
        "is_shortened": scan.is_shortened,
        "resolve_failed": scan.resolve_failed,
        "is_redirected": scan.is_redirected,
        "redirect_count": scan.redirect_count,
        "resolver_duration_ms": scan.resolver_duration_ms,
        "resolver_status_code": scan.resolver_status_code,
        "resolver_error": scan.resolver_error,

        "whois_available": scan.whois_available,
        "domain_age_days": scan.domain_age_days,
        "is_new_domain": scan.is_new_domain,

        "dns_available": scan.dns_available,
        "has_mx": scan.has_mx,
        "mx_count": scan.mx_count,
        "ns_count": scan.ns_count,
        "a_count": scan.a_count,
        "ip_count": scan.ip_count,
        "resolved_ip": scan.resolved_ip,
        "is_private_ip": scan.is_private_ip,

        "ssl_available": scan.ssl_available,
        "ssl_issuer": scan.ssl_issuer,
        "ssl_subject": scan.ssl_subject,
        "ssl_valid_days": scan.ssl_valid_days,
        "ssl_days_until_expiry": scan.ssl_days_until_expiry,
        "ssl_is_expired": scan.ssl_is_expired,
        "ssl_is_lets_encrypt": scan.ssl_is_lets_encrypt,
    }

    target_url = scan.final_url or scan.normalized_url
    html = fetch_html(target_url)

    if not html:
        return {
            "scan_id": scan.id,
            "url": scan.url,
            "url_analysis": url_analysis,
            "html_available": False,
            "html_analysis": None,
        }

    html_result = analyze_html(target_url, html)

    return {
        "scan_id": scan.id,
        "url": scan.url,
        "url_analysis": url_analysis,
        "html_available": True,
        "html_analysis": html_result,
    }

@router.get("/{scan_id}/report")
def get_ai_report(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found")

    if (
        scan.user_id is not None
        and scan.user_id != current_user.id
        and not current_user.is_admin
    ):
        raise HTTPException(status_code=403, detail="Access denied")

    # 캐시된 리포트가 있으면 바로 반환
    if scan.ai_report:
        return {
            "scan_id": scan.id,
            "report": scan.ai_report,
            "cached": True,
        }

    # 없으면 새로 생성
    url_analysis = {
        "url": scan.url,
        "final_url": scan.final_url,
        "prediction_label": scan.prediction_label,
        "safety_score": scan.safety_score,
        "level": scan.level,
        "final_probability": scan.final_probability,
        "reason": scan.rule_reasons or scan.reason,
    }

    target_url = scan.final_url or scan.normalized_url
    html = fetch_html(target_url)
    html_result = analyze_html(target_url, html) if html else None

    report_text = generate_report(url_analysis, html_result)

    if report_text is None:
        raise HTTPException(
            status_code=503,
            detail="AI 리포트 생성에 실패했습니다. 잠시 후 다시 시도해주세요."
        )

    scan.ai_report = report_text
    db.commit()

    return {
        "scan_id": scan.id,
        "report": report_text,
        "cached": False,
    }


@router.post("/{scan_id}/email-report")
def send_email_report(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan result not found"
        )

    # 로그인만 되어 있으면 이메일 전송 허용
    # 단, 특정 사용자 소유 기록이면 본인/관리자만 허용
    if (
        scan.user_id is not None
        and scan.user_id != current_user.id
        and not current_user.is_admin
    ):
        raise HTTPException(
            status_code=403,
            detail="Access denied"
        )

    report_text = scan.ai_report

    # AI 리포트가 없으면 새로 생성
    if not report_text:
        url_analysis = {
            "url": scan.url,
            "final_url": scan.final_url,
            "prediction_label": scan.prediction_label,
            "safety_score": scan.safety_score,
            "level": scan.level,
            "final_probability": scan.final_probability,
            "reason": scan.rule_reasons or scan.reason,
        }

        target_url = scan.final_url or scan.normalized_url

        html = fetch_html(target_url)

        html_result = (
            analyze_html(target_url, html)
            if html else None
        )

        report_text = generate_report(
            url_analysis,
            html_result
        )

        if report_text is None:
            raise HTTPException(
                status_code=503,
                detail="Failed to generate report"
            )

        scan.ai_report = report_text
        db.commit()

    html_body = f"""
    <html>
        <body style="font-family: Arial, sans-serif; line-height:1.6;">
            <h2>🔒 SafeLink 상세 분석 리포트</h2>

            <hr>

            <p><b>검사 URL:</b><br>{scan.url}</p>

            <p><b>최종 URL:</b><br>{scan.final_url or '-'}</p>

            <p><b>예측 결과:</b><br>{scan.prediction_label}</p>

            <p><b>위험 점수:</b><br>{scan.risk_score}</p>

            <p><b>위험 등급:</b><br>{scan.level or '-'}</p>

            <p><b>분석 사유:</b><br>{scan.reason or '-'}</p>

            <hr>

            <h3>📋 AI 상세 분석</h3>

            <div style="
                background:#f5f5f5;
                padding:16px;
                border-radius:8px;
                white-space:pre-wrap;
            ">
                {report_text}
            </div>

            <hr>

            <p style="font-size:12px;color:gray;">
                본 메일은 SafeLink 시스템에서 자동 발송되었습니다.
            </p>
        </body>
    </html>
    """

    send_html_email(
        to_email=current_user.email,
        subject="SafeLink URL 상세 분석 리포트",
        html_body=html_body,
    )

    return {
        "message": "Detailed report email sent successfully",
        "email": current_user.email,
    }