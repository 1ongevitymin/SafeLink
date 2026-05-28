def predict_url(url: str):
    url_lower = url.lower()

    # 기본값
    prediction_label = "safe"
    risk_score = 0.1
    reason = "No obvious phishing pattern detected."
    model_version = "dummy-v1"

    # 규칙 기반 더미 판단
    suspicious_keywords = ["login", "verify", "bank", "secure", "update", "account"]

    if url_lower.startswith("http://"):
        prediction_label = "phishing"
        risk_score = 0.85
        reason = "Insecure protocol (http) detected."

    elif any(keyword in url_lower for keyword in suspicious_keywords):
        prediction_label = "suspicious"
        risk_score = 0.65
        reason = "Suspicious keyword detected in URL."

    return {
        "prediction_label": prediction_label,
        "risk_score": risk_score,
        "reason": reason,
        "model_version": model_version
    }