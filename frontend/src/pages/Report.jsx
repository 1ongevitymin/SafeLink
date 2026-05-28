import { useLocation, useNavigate, useParams } from "react-router-dom";
import { useEffect, useRef, useState } from "react";
import api from "../api/axios";
import Header from "../components/Header";
import Icon from '../components/Icon'

const LEVEL_CONFIG = {
  높음: {
    label: "높음",
    color: "#E8341C",
    bg: "#FFF1EF",
    trackColor: "#FCDDD9",
    tag: "위험",
    tagBg: "#FCDDD9",
    tagColor: "#B02510",
    desc: "이 사이트는 악성코드, 피싱, 또는 개인정보 탈취 위험이 매우 높습니다.",
    icon: "warning-error",
    badgeBg: "bg-red-100",
    badgeText: "text-red-700",
  },
  보통: {
    label: "보통",
    color: "#E07B18",
    bg: "#FFF8EF",
    trackColor: "#FDEBD2",
    tag: "주의",
    tagBg: "#FDEBD2",
    tagColor: "#935010",
    desc: "일부 의심 요소가 발견되었습니다. 개인정보 입력 시 주의하세요.",
    icon: "warning-caution",
    badgeBg: "bg-yellow-100",
    badgeText: "text-yellow-700",
  },
  낮음: {
    label: "낮음",
    color: "#1A9E5C",
    bg: "#EDFBF4",
    trackColor: "#C6F0DC",
    tag: "안전",
    tagBg: "#C6F0DC",
    tagColor: "#0E6B3E",
    desc: "특이사항이 발견되지 않았습니다. 안전하게 이용할 수 있습니다.",
    icon: "check-green",
    badgeBg: "bg-green-100",
    badgeText: "text-green-700",
  },
};

const AI_GUIDE_CONFIG = {
  높음: {
    title: "주의가 필요한 URL입니다",
    summary:
      "위험 신호가 강하게 확인되었습니다. 접속하거나 개인정보를 입력하지 않는 것이 안전합니다.",
    actions: [
      "해당 링크로의 접속을 중단해주세요.",
      "이미 로그인 정보를 입력했다면 비밀번호를 변경해주세요.",
      "결제 또는 금융정보를 입력했다면 거래 내역을 확인해주세요.",
    ],
  },
  보통: {
    title: "신중한 확인이 필요한 URL입니다",
    summary:
      "일부 의심 요소가 확인되었습니다. 출처가 확실하지 않다면 접속이나 정보 입력을 피하는 것이 좋습니다.",
    actions: [
      "링크를 보낸 사람이나 기관이 신뢰할 수 있는지 확인해주세요.",
      "개인정보, 인증번호, 결제정보 입력은 보류해주세요.",
      "필요한 경우 공식 홈페이지 주소를 직접 입력해 접속해주세요.",
    ],
  },
  낮음: {
    title: "현재 확인된 위험은 낮습니다",
    summary:
      "현재 분석에서는 뚜렷한 위험 신호가 발견되지 않았습니다. 다만 중요한 정보 입력 전에는 주소를 다시 확인해주세요.",
    actions: [
      "주소창의 도메인이 의도한 사이트와 일치하는지 확인해주세요.",
      "비밀번호나 결제정보 입력 전 보안 연결 여부를 확인해주세요.",
      "의심스러운 변화가 있으면 다시 검사를 진행해주세요.",
    ],
  },
};

const REASON_LEVEL_MAP = {
  SAFE: "안전",
  SUSPICIOUS: "주의",
  PHISHING: "위험",
  DANGER: "위험",
};

const RULE_TEXT_MAP = {
  policy_whitelist: "안전 목록에 등록된 URL입니다.",
  policy_blacklist: "차단 목록에 등록된 위험 URL입니다.",
  whitelist: "안전 목록에 등록된 URL입니다.",
  blacklist: "차단 목록에 등록된 위험 URL입니다.",
  suspicious_keyword: "피싱에 사용될 수 있는 의심 키워드가 포함되어 있습니다.",
  phishing_keyword: "피싱 관련 위험 키워드가 포함되어 있습니다.",
  shortened_url: "단축 URL이 사용되어 실제 접속 주소 확인이 필요합니다.",
  short_url: "단축 URL이 사용되어 실제 접속 주소 확인이 필요합니다.",
  ip_address: "도메인 대신 IP 주소가 사용되었습니다.",
  suspicious_tld: "주의가 필요한 도메인 확장자가 사용되었습니다.",
};

function formatProbability(value) {
  const number = Number(value);
  if (Number.isNaN(number)) return value;
  return `${(number * 100).toFixed(2)}%`;
}

function translateRules(value) {
  return String(value)
    .split(/[,;]/)
    .map((rule) => rule.trim())
    .filter(Boolean)
    .map((rule) => RULE_TEXT_MAP[rule] || `추가 탐지 기준이 적용되었습니다. (${rule})`)
    .join(" ");
}

function parseReason(reason) {
  if (!reason) return [];
  return String(reason)
    .split("|")
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      const separatorIndex = item.indexOf(":");
      if (separatorIndex === -1) return { label: "분석 결과", value: item };
      const key = item.slice(0, separatorIndex).trim();
      const value = item.slice(separatorIndex + 1).trim();
      switch (key) {
        case "Safety Score": return { label: "안전 점수", value: `${value}점` };
        case "Level": return { label: "판정 등급", value: REASON_LEVEL_MAP[value.toUpperCase()] || value };
        case "Final Probability": return { label: "최종 위험 확률", value: formatProbability(value) };
        case "Base Probability": return { label: "기본 위험 확률", value: formatProbability(value) };
        case "Rules": return { label: "적용 기준", value: translateRules(value) };
        default: return { label: key, value };
      }
    });
}

function DonutChart({ score, color, trackColor }) {
  const [displayed, setDisplayed] = useState(0);
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (circumference * displayed) / 100;

  useEffect(() => {
    let start = null;
    let animationId = null;
    const duration = 1000;
    const step = (timestamp) => {
      if (!start) start = timestamp;
      const progress = Math.min((timestamp - start) / duration, 1);
      const ease = 1 - Math.pow(1 - progress, 3);
      setDisplayed(Math.round(ease * score));
      if (progress < 1) animationId = requestAnimationFrame(step);
    };
    animationId = requestAnimationFrame(step);
    return () => { if (animationId) cancelAnimationFrame(animationId); };
  }, [score]);

  return (
    <svg width="130" height="130" viewBox="0 0 130 130">
      <circle cx="65" cy="65" r={radius} fill="none" stroke={trackColor} strokeWidth="12" />
      <circle cx="65" cy="65" r={radius} fill="none" stroke={color} strokeWidth="12"
        strokeLinecap="round" strokeDasharray={circumference} strokeDashoffset={dashOffset}
        transform="rotate(-90 65 65)" style={{ transition: "stroke-dashoffset 0.05s linear" }} />
      <text x="65" y="61" textAnchor="middle" dominantBaseline="middle" fontSize="25"
        fontWeight="700" fill={color} fontFamily="'DM Mono', monospace">{displayed}</text>
      <text x="65" y="82" textAnchor="middle" dominantBaseline="middle" fontSize="11"
        fontWeight="600" fill={color} opacity="0.75">위험 점수</text>
    </svg>
  );
}

function InfoBox({ label, value, icon, color }) {
  return (
    <div style={{ background: "#FFFFFF", borderRadius: "16px", padding: "16px 18px", border: "1.5px solid #E7EDE9", boxShadow: "0 3px 12px rgba(0, 0, 0, 0.04)" }}>
      <div style={{ display: "flex", alignItems: "center", gap: "7px", marginBottom: "10px" }}>
        <span style={{ width: "7px", height: "7px", borderRadius: "50%", background: color, flexShrink: 0 }} />
        <span style={{ fontSize: "11px", fontWeight: "800", color: "#7A867F", letterSpacing: "0.08em" }}>{label}</span>
      </div>
      <div style={{ display: "flex", alignItems: "flex-start", gap: "10px", background: "#F7FAF8", borderRadius: "10px", padding: "11px 12px" }}>
        <span style={{ fontSize: "15px", lineHeight: "1.55", flexShrink: 0 }}>{icon}</span>
        <span title={value} style={{ fontSize: "13px", fontWeight: "500", color: "#28352E", lineHeight: "1.55", wordBreak: "break-all", overflowWrap: "anywhere" }}>{value}</span>
      </div>
    </div>
  );
}

function SectionCard({ title, subtitle, children }) {
  return (
    <div style={{ background: "#FFFFFF", borderRadius: "18px", padding: "20px", border: "1.5px solid #EBEBEB", boxShadow: "0 4px 16px rgba(0,0,0,0.035)" }}>
      <div style={{ marginBottom: "14px" }}>
        <p style={{ fontSize: "13px", fontWeight: "800", color: "#777", letterSpacing: "0.06em", margin: "0 0 4px" }}>{title}</p>
        {subtitle && <p style={{ fontSize: "12px", color: "#999", margin: 0, lineHeight: "1.55" }}>{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

function KeyValueRow({ label, value }) {
  return (
    <div style={{ display: "grid", gridTemplateColumns: "98px 1fr", gap: "10px", alignItems: "start", padding: "9px 0", borderBottom: "1px solid #F0F0F0" }}>
      <span style={{ fontSize: "12px", fontWeight: "800", color: "#8A958F", lineHeight: "1.65" }}>{label}</span>
      <span style={{ fontSize: "13px", color: "#444", lineHeight: "1.65", wordBreak: "keep-all", overflowWrap: "break-word" }}>{value}</span>
    </div>
  );
}

function UrlAnalysisCard({ result, score, level, cfg }) {
  const normalizedUrl = result.normalized_url ?? result.url ?? "정보 없음";
  return (
    <SectionCard title="URL 분석" subtitle="검사 대상 URL의 기본 보안 요소를 확인합니다.">
      <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <div style={{ display: "flex", alignItems: "flex-start", gap: "9px", padding: "12px 13px", borderRadius: "12px", background: result.url?.startsWith("https") ? "#EDFBF4" : "#FFF1EF", border: `1px solid ${result.url?.startsWith("https") ? "#C6F0DC" : "#FCDDD9"}` }}>
          <span style={{ width: "20px", height: "20px", borderRadius: "50%", background: result.url?.startsWith("https") ? "#C6F0DC" : "#FCDDD9", color: result.url?.startsWith("https") ? "#0E6B3E" : "#B02510", display: "flex", alignItems: "center", justifyContent: "center", fontSize: "11px", fontWeight: "800", flexShrink: 0, marginTop: "1px" }}>
            <Icon name={result.url?.startsWith("https") ? "check-green" : "warning-error"} size={13} />
          </span>
          <span style={{ fontSize: "13px", color: "#444", lineHeight: "1.65" }}>
            {result.url?.startsWith("https") ? "HTTPS 프로토콜을 사용하고 있습니다." : "HTTP 프로토콜이 감지되었습니다. 보안 연결이 적용되지 않았을 수 있습니다."}
          </span>
        </div>
        <div style={{ padding: "12px 13px", borderRadius: "12px", background: "#F7FAF8", border: "1px solid #E7EDE9" }}>
          <p style={{ fontSize: "12px", fontWeight: "800", color: "#8A958F", margin: "0 0 7px" }}>정규화 URL</p>
          <p style={{ fontSize: "13px", color: "#333", lineHeight: "1.7", margin: 0, wordBreak: "break-all", overflowWrap: "anywhere" }}>{normalizedUrl}</p>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
          <div style={{ borderRadius: "12px", padding: "13px", background: cfg.bg, border: `1px solid ${cfg.trackColor}` }}>
            <p style={{ fontSize: "11px", fontWeight: "800", color: "#777", margin: "0 0 5px" }}>판정 등급</p>
            <p style={{ fontSize: "18px", fontWeight: "800", color: cfg.color, margin: 0 }}>{level}</p>
          </div>
          <div style={{ borderRadius: "12px", padding: "13px", background: cfg.bg, border: `1px solid ${cfg.trackColor}` }}>
            <p style={{ fontSize: "11px", fontWeight: "800", color: "#777", margin: "0 0 5px" }}>위험 점수</p>
            <p style={{ fontSize: "18px", fontWeight: "800", color: cfg.color, margin: 0 }}>{score}점</p>
          </div>
        </div>
      </div>
    </SectionCard>
  );
}

function ReasonCard({ items, cfg }) {
  return (
    <SectionCard title="판정 사유" subtitle="모델이 판단한 주요 근거를 보기 쉽게 정리했습니다.">
      {items.length > 0 ? (
        <div style={{ borderRadius: "14px", background: "#FAFCFB", border: `1px solid ${cfg.trackColor}`, padding: "12px 14px" }}>
          {items.map((item, index) => <KeyValueRow key={`${item.label}-${index}`} label={item.label} value={item.value} />)}
        </div>
      ) : (
        <p style={{ fontSize: "13px", color: "#777", lineHeight: "1.7", margin: 0 }}>제공된 판정 사유가 없습니다.</p>
      )}
    </SectionCard>
  );
}

function ModelCard({ result, score, cfg }) {
  return (
    <SectionCard title="모델 정보" subtitle="검사에 사용된 모델과 최종 판정 정보를 확인합니다.">
      <div style={{ borderRadius: "14px", background: "#FAFCFB", border: "1px solid #E7EDE9", padding: "12px 14px" }}>
        <KeyValueRow label="모델 판정" value={`${result.prediction_label ?? "정보 없음"} / 위험 점수 ${score}점`} />
        <KeyValueRow label="모델 버전" value={result.model_version || "모델 정보 없음"} />
        <KeyValueRow label="결과 ID" value={result.id ? String(result.id) : "정보 없음"} />
      </div>
    </SectionCard>
  );
}

export default function Report() {
  const { id } = useParams();
  const { state } = useLocation();
  const navigate = useNavigate();

  // ── 모든 useState/useRef는 여기에 ──────────────────────────
  const [result, setResult] = useState(state?.result || null);
  const [loading, setLoading] = useState(!state?.result);

  const [showAiReport, setShowAiReport] = useState(false);
  const [closingAiReport, setClosingAiReport] = useState(false);
  const [aiReportText, setAiReportText] = useState("");
  const [aiReportLoading, setAiReportLoading] = useState(false);
  const [aiReportError, setAiReportError] = useState("");
  const [aiReportCached, setAiReportCached] = useState(null);

  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);

  const aiReportRef = useRef(null);
  // ────────────────────────────────────────────────────────────

  useEffect(() => {
    if (!state?.result && id) {
      const fetchReport = async () => {
        try {
          const response = await api.get(`/history/${id}`);
          setResult(response.data);
        } catch (err) {
          if (err.response?.status === 401) {
            navigate("/login");
          } else {
            alert("리포트를 불러올 수 없습니다.");
            navigate("/check");
          }
        } finally {
          setLoading(false);
        }
      };
      fetchReport();
    }
  }, [id, state, navigate]);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#F7F7F7]">
        <Header />
        <div className="flex min-h-[calc(100vh-73px)] items-center justify-center">
          <p className="text-[#4a6b52]">리포트 불러오는 중...</p>
        </div>
      </div>
    );
  }

  if (!result) {
    return (
      <div className="min-h-screen bg-[#F7F7F7]">
        <Header />
        <div className="flex min-h-[calc(100vh-73px)] items-center justify-center">
          <div className="text-center">
            <p className="mb-4 text-[#1c2b21]">리포트를 찾을 수 없습니다.</p>
            <button onClick={() => navigate("/check")} className="rounded-full bg-[#4a6a4a] px-6 py-2 text-sm text-white">
              검사 페이지로 이동
            </button>
          </div>
        </div>
      </div>
    );
  }

  const rawRiskScore = Number(result.risk_score);
  const score = Number.isFinite(rawRiskScore) ? Math.round(rawRiskScore * 100) : 0;

  const levelMap = { phishing: "높음", suspicious: "보통", safe: "낮음" };
  const level = levelMap[result.prediction_label] ?? "낮음";
  const cfg = LEVEL_CONFIG[level];
  const aiGuide = AI_GUIDE_CONFIG[level];
  const scannedAt = result.created_at ? new Date(result.created_at).toLocaleString("ko-KR") : "검사 시각 정보 없음";
  const reasonItems = parseReason(result.reason);

  const handleEmailAlert = async () => {
    try {
      setEmailSending(true);
      setEmailSent(false);
      const response = await api.post(`/scan/${result.id}/email-report`);
      setEmailSent(true);
      alert(`리포트가 ${response.data.email}로 발송되었습니다.`);
    } catch (err) {
      console.error(err);
      if (err.response?.status === 401) {
        alert("로그인이 필요합니다.");
        navigate("/login");
      } else if (err.response?.status === 403) {
        alert("해당 리포트에 접근 권한이 없습니다.");
      } else if (err.response?.status === 503) {
        alert("AI 리포트 생성에 실패했습니다. 잠시 후 다시 시도해주세요.");
      } else {
        alert("이메일 발송 중 오류가 발생했습니다.");
      }
    } finally {
      setEmailSending(false);
    }
  };

  const handleAiReport = async () => {
    setClosingAiReport(false);
    setShowAiReport(true);
    setAiReportError("");
    setTimeout(() => {
      aiReportRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 100);
    if (aiReportText || aiReportLoading) return;
    try {
      setAiReportLoading(true);
      const response = await api.get(`/scan/${result.id}/report`);
      const generatedReport = response.data?.report;
      if (!generatedReport) {
        setAiReportError("AI 분석 리포트 내용이 없습니다.");
        return;
      }
      setAiReportText(generatedReport);
      setAiReportCached(Boolean(response.data?.cached));
    } catch (err) {
      console.error("AI 분석 리포트 생성 오류:", err);
      if (err.response?.status === 401) {
        alert("로그인 후 이용가능합니다.");
        navigate("/login");
        return;
      }
      if (err.response?.status === 503) {
        setAiReportError(err.response?.data?.detail || "AI 분석 리포트를 생성하지 못했습니다. 잠시 후 다시 시도해주세요.");
        return;
      }
      setAiReportError("AI 분석 리포트를 불러오는 중 오류가 발생했습니다.");
    } finally {
      setAiReportLoading(false);
    }
  };

  const handleCloseAiReport = () => {
    setClosingAiReport(true);
    setTimeout(() => {
      setShowAiReport(false);
      setClosingAiReport(false);
    }, 280);
  };

  return (
    <div className="min-h-screen bg-[#F7F7F7]">
      <Header />
      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
      <main style={{ minHeight: "calc(100vh - 73px)", background: "#F7F7F7", padding: "40px 20px 60px", fontFamily: "'Pretendard', 'Apple SD Gothic Neo', sans-serif" }}>
        <div style={{ width: "100%", maxWidth: "760px", margin: "0 auto", display: "flex", flexDirection: "column", gap: "16px" }}>

          {/* 헤더 카드 */}
          <div style={{ background: cfg.bg, borderRadius: "22px", padding: "26px 26px 24px", border: `1.5px solid ${cfg.trackColor}`, boxShadow: "0 6px 24px rgba(0,0,0,0.04)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: "30px", alignItems: "center", flexWrap: "wrap" }}>
              <div>
                <span style={{ display: "inline-block", background: cfg.tagBg, color: cfg.tagColor, fontSize: "21px", fontWeight: "750", padding: "5px 14px", borderRadius: "999px", letterSpacing: "0.04em", marginBottom: "20px" }}>
                  <Icon name={cfg.icon} size={13} />&nbsp;&nbsp;{cfg.tag}
                </span>
                <h1 style={{ fontSize: "20px", fontWeight: "800", color: "#111", margin: "0 0 9px", letterSpacing: "-0.5px" }}>상세 리포트</h1>
                <p style={{ fontSize: "14px", color: "#666", lineHeight: "1.65", margin: 0 }}>검사 결과를 항목별로 정리해 URL 위험도를 확인할 수 있습니다.</p>
              </div>
              <DonutChart score={score} color={cfg.color} trackColor={cfg.trackColor} />
            </div>
          </div>

          {/* URL / 시각 정보 */}
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "14px" }}>
            <InfoBox label="검사 대상 URL" value={result.url || "URL 정보 없음"} icon={<Icon name="link-green" size={16} />} color={cfg.color} />
            <InfoBox label="검사 일시" value={scannedAt} icon={<Icon name="clock" size={16} />} color={cfg.color} />
          </div>

          {/* 분석 / 판정 사유 */}
          <div style={{ display: "grid", gridTemplateColumns: "1.1fr 1fr", gap: "16px", alignItems: "start" }}>
            <UrlAnalysisCard result={result} score={score} level={level} cfg={cfg} />
            <ReasonCard items={reasonItems} cfg={cfg} />
          </div>

          <ModelCard result={result} score={score} cfg={cfg} />

          {/* 액션 버튼 */}
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px", flexWrap: "wrap", marginTop: "4px" }}>
            <button
              onClick={() => navigate(-1)}
              style={{ flex: "1 1 160px", padding: "14px", borderRadius: "14px", border: "1.5px solid #E0E0E0", background: "#FFFFFF", color: "#777", fontSize: "14px", fontWeight: "700", cursor: "pointer" }}
            >
              ← 결과로 돌아가기
            </button>

            <button
              onClick={handleAiReport}
              style={{ flex: "1 1 160px", padding: "14px", borderRadius: "14px", border: `1.5px solid ${cfg.trackColor}`, background: cfg.bg, color: cfg.color, fontSize: "14px", fontWeight: "800", cursor: "pointer" }}
            >
              AI 분석 리포트
            </button>

            <button
              onClick={handleEmailAlert}
              disabled={emailSending}
              style={{
                flex: "1 1 180px",
                padding: "14px",
                borderRadius: "14px",
                border: emailSent ? `1.5px solid ${cfg.color}` : "none",
                background: emailSent ? cfg.bg : cfg.color,
                color: emailSent ? cfg.color : "#FFFFFF",
                fontSize: "14px",
                fontWeight: "800",
                cursor: emailSending ? "not-allowed" : "pointer",
                opacity: emailSending ? 0.7 : 1,
                boxShadow: emailSent ? "none" : `0 4px 18px ${cfg.color}44`,
                transition: "all 0.2s ease",
              }}
            >
              {emailSending ? "발송 중..." : emailSent ? "발송 완료 ✓" : "이메일로 결과 발송"}
            </button>
          </div>

          {/* 공유 링크 */}
          <button
            onClick={() => { navigator.clipboard.writeText(`${window.location.origin}/report/${result.id}`); alert("공유 링크가 복사되었습니다!"); }}
            style={{ width: "100%", padding: "14px", borderRadius: "14px", border: "1.5px solid #E0E0E0", background: "transparent", color: "#888", fontSize: "14px", fontWeight: "700", cursor: "pointer" }}
          >
            <Icon name="link-white" size={15} /> 공유 링크 복사
          </button>

          {/* AI 리포트 패널 */}
          {showAiReport && (
            <div ref={aiReportRef} style={{ maxHeight: closingAiReport ? "0px" : "1500px", opacity: closingAiReport ? 0 : 1, transform: closingAiReport ? "translateY(-10px)" : "translateY(0)", overflow: "hidden", marginTop: closingAiReport ? "0px" : "8px", transition: "max-height 0.32s ease, opacity 0.22s ease, transform 0.22s ease, margin-top 0.28s ease" }}>
              <div style={{ background: "#FFFFFF", borderRadius: "18px", border: "1.5px solid #EBEBEB", padding: "20px", boxShadow: "0 4px 16px rgba(0,0,0,0.04)" }}>
                <div style={{ marginBottom: "14px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
                  <div>
                    <h3 style={{ fontSize: "16px", fontWeight: "800", color: "#1c2b21", margin: "0 0 5px" }}>AI 분석 리포트</h3>
                    <p style={{ fontSize: "12px", color: "#8A958F", margin: 0, lineHeight: "1.55" }}>검사 결과를 바탕으로 AI가 위험 요소와 주의사항을 설명합니다.</p>
                  </div>
                  <button type="button" onClick={handleCloseAiReport} style={{ borderRadius: "999px", border: "1px solid #ddd", background: "#fff", padding: "6px 12px", fontSize: "12px", color: "#666", cursor: "pointer", flexShrink: 0 }}>닫기</button>
                </div>

                {aiReportLoading ? (
                  <div style={{ minHeight: "150px", borderRadius: "14px", background: "#F8FCFA", border: "1px solid #E7EDE9", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: "12px", color: "#4a8c6a", textAlign: "center" }}>
                    <span style={{ width: "26px", height: "26px", borderRadius: "50%", border: "3px solid #d8edd8", borderTopColor: "#4a8c6a", animation: "spin 0.8s linear infinite" }} />
                    <span style={{ fontSize: "13px", fontWeight: "700" }}>AI 모델이 분석 리포트를 생성하고 있습니다...</span>
                  </div>
                ) : aiReportError ? (
                  <div style={{ minHeight: "150px", borderRadius: "14px", background: "#FFF8F8", border: "1px solid #F0D8D8", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: "12px", padding: "18px", textAlign: "center" }}>
                    <p style={{ margin: 0, color: "#c04040", fontSize: "13px", lineHeight: "1.7" }}>{aiReportError}</p>
                    <button type="button" onClick={handleAiReport} style={{ border: "1px solid #b8d8c8", borderRadius: "999px", background: "#fff", color: "#4a8c6a", padding: "8px 16px", fontSize: "12px", fontWeight: "700", cursor: "pointer" }}>다시 시도</button>
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
                    <div style={{ padding: "16px", borderRadius: "14px", background: cfg.bg, border: `1px solid ${cfg.trackColor}` }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "9px" }}>
                        <span style={{ width: "22px", height: "22px", borderRadius: "50%", background: cfg.tagBg, color: cfg.tagColor, display: "flex", alignItems: "center", justifyContent: "center", fontSize: "12px", fontWeight: "800", flexShrink: 0 }}>
                          <Icon name={cfg.icon} size={13} />
                        </span>
                        <p style={{ fontSize: "14px", fontWeight: "800", color: cfg.color, margin: 0 }}>{aiGuide.title}</p>
                      </div>
                      <p style={{ fontSize: "13px", color: "#4B554F", lineHeight: "1.75", margin: 0, wordBreak: "keep-all" }}>{aiGuide.summary}</p>
                    </div>

                    <div>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", marginBottom: "10px" }}>
                        <p style={{ fontSize: "13px", fontWeight: "800", color: "#333", margin: 0 }}>AI 상세 해석</p>
                        {aiReportCached !== null && (
                          <span style={{ padding: "4px 9px", borderRadius: "999px", background: "#EFF7F2", color: "#668D76", fontSize: "11px", fontWeight: "700" }}>
                            {aiReportCached ? "저장된 결과" : "새로 생성됨"}
                          </span>
                        )}
                      </div>
                      <div style={{ maxHeight: "430px", overflowY: "auto", borderRadius: "14px", background: "#F8FCFA", border: "1px solid #E7EDE9", padding: "16px", color: "#444", fontSize: "14px", lineHeight: "1.9" }}>
                        {aiReportText.split(/\n{2,}/).filter((p) => p.trim()).map((paragraph, index) => (
                          <p key={index} style={{ whiteSpace: "pre-line", margin: index === 0 ? 0 : "14px 0 0", wordBreak: "keep-all", overflowWrap: "break-word" }}>{paragraph.trim()}</p>
                        ))}
                      </div>
                    </div>

                    <div style={{ padding: "16px", borderRadius: "14px", background: "#FFFFFF", border: "1px solid #E7EDE9" }}>
                      <p style={{ fontSize: "13px", fontWeight: "800", color: "#333", margin: "0 0 12px" }}>권장 행동</p>
                      <div style={{ display: "flex", flexDirection: "column", gap: "9px" }}>
                        {aiGuide.actions.map((action, index) => (
                          <div key={action} style={{ display: "flex", alignItems: "flex-start", gap: "9px" }}>
                            <span style={{ width: "18px", height: "18px", borderRadius: "50%", background: cfg.bg, color: cfg.color, display: "flex", alignItems: "center", justifyContent: "center", fontSize: "11px", fontWeight: "800", flexShrink: 0, marginTop: "2px" }}>{index + 1}</span>
                            <span style={{ fontSize: "13px", color: "#555", lineHeight: "1.7", wordBreak: "keep-all" }}>{action}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
