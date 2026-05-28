import { useLocation, useNavigate, useParams } from "react-router-dom";
import { useEffect, useState } from "react";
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

  if (Number.isNaN(number)) {
    return value;
  }

  return `${(number * 100).toFixed(2)}%`;
}

function translateRules(value) {
  return String(value)
    .split(/[,;]/)
    .map((rule) => rule.trim())
    .filter(Boolean)
    .map((rule) => {
      return RULE_TEXT_MAP[rule] || `추가 탐지 기준이 적용되었습니다. (${rule})`;
    })
    .join(" ");
}

function parseReason(reason) {
  if (!reason) {
    return [];
  }

  return String(reason)
    .split("|")
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      const separatorIndex = item.indexOf(":");

      if (separatorIndex === -1) {
        return {
          label: "분석 결과",
          value: item,
        };
      }

      const key = item.slice(0, separatorIndex).trim();
      const value = item.slice(separatorIndex + 1).trim();

      switch (key) {
        case "Safety Score":
          return {
            label: "안전 점수",
            value: `${value}점`,
          };

        case "Level":
          return {
            label: "판정 등급",
            value: REASON_LEVEL_MAP[value.toUpperCase()] || value,
          };

        case "Final Probability":
          return {
            label: "최종 위험 확률",
            value: formatProbability(value),
          };

        case "Base Probability":
          return {
            label: "기본 위험 확률",
            value: formatProbability(value),
          };

        case "Rules":
          return {
            label: "적용 기준",
            value: translateRules(value),
          };

        default:
          return {
            label: key,
            value,
          };
      }
    });
}

function GaugeRing({ score, color, trackColor }) {
  const [displayed, setDisplayed] = useState(0);
  const r = 72;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ - (circ * displayed) / 100;

  useEffect(() => {
    let start = null;
    let animationId = null;
    const duration = 1100;

    const step = (timestamp) => {
      if (!start) {
        start = timestamp;
      }

      const progress = Math.min((timestamp - start) / duration, 1);
      const ease = 1 - Math.pow(1 - progress, 3);

      setDisplayed(Math.round(ease * score));

      if (progress < 1) {
        animationId = requestAnimationFrame(step);
      }
    };

    animationId = requestAnimationFrame(step);

    return () => {
      if (animationId) {
        cancelAnimationFrame(animationId);
      }
    };
  }, [score]);

  return (
    <svg width="180" height="180" viewBox="0 0 180 180">
      <circle
        cx="90"
        cy="90"
        r={r}
        fill="none"
        stroke={trackColor}
        strokeWidth="14"
      />

      <circle
        cx="90"
        cy="90"
        r={r}
        fill="none"
        stroke={color}
        strokeWidth="14"
        strokeLinecap="round"
        strokeDasharray={circ}
        strokeDashoffset={dashOffset}
        transform="rotate(-90 90 90)"
        style={{ transition: "stroke-dashoffset 0.05s linear" }}
      />

      <text
        x="90"
        y="84"
        textAnchor="middle"
        dominantBaseline="middle"
        fontSize="34"
        fontWeight="700"
        fill={color}
        fontFamily="'DM Mono', monospace"
      >
        {displayed}
      </text>

      <text
        x="90"
        y="108"
        textAnchor="middle"
        dominantBaseline="middle"
        fontSize="13"
        fontWeight="500"
        fill={color}
        fontFamily="'Pretendard', sans-serif"
        opacity="0.7"
      >
        위험 점수
      </text>
    </svg>
  );
}

function UrlCard({ url, color }) {
  return (
    <div
      style={{
        background: "#FFFFFF",
        borderRadius: "16px",
        padding: "16px 18px",
        marginBottom: "16px",
        border: "1.5px solid #E7EDE9",
        boxShadow: "0 3px 12px rgba(0, 0, 0, 0.04)",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: "7px",
          marginBottom: "9px",
        }}
      >
        <span
          style={{
            width: "7px",
            height: "7px",
            borderRadius: "50%",
            background: color,
            flexShrink: 0,
          }}
        />

        <span
          style={{
            fontSize: "11px",
            fontWeight: "700",
            color: "#7A867F",
            letterSpacing: "0.08em",
          }}
        >
          검사 대상 URL
        </span>
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: "10px",
          background: "#F7FAF8",
          borderRadius: "10px",
          padding: "11px 12px",
        }}
      >
        <span
          style={{
            fontSize: "15px",
            lineHeight: "1.55",
            flexShrink: 0,
          }}
        >
          <Icon name="link-green" size={15} />
        </span>

        <span
          title={url}
          style={{
            fontSize: "13px",
            fontWeight: "500",
            color: "#28352E",
            lineHeight: "1.55",
            wordBreak: "break-all",
          }}
        >
          {url}
        </span>
      </div>
    </div>
  );
}

function ReasonCard({ items, config }) {
  if (items.length === 0) {
    return null;
  }

  return (
    <div
      style={{
        background: "#FFFFFF",
        borderRadius: "14px",
        padding: "16px",
        marginTop: "10px",
        border: `1px solid ${config.trackColor}`,
        textAlign: "left",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: "8px",
          marginBottom: "14px",
        }}
      >
        <span
          style={{
            width: "5px",
            height: "18px",
            borderRadius: "999px",
            background: config.color,
            flexShrink: 0,
          }}
        />

        <span
          style={{
            fontSize: "14px",
            fontWeight: "700",
            color: "#333",
          }}
        >
          판정 사유
        </span>
      </div>

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "10px",
        }}
      >
        {items.map((item, index) => (
          <div
            key={`${item.label}-${index}`}
            style={{
              display: "grid",
              gridTemplateColumns: "98px 1fr",
              gap: "10px",
              alignItems: "start",
            }}
          >
            <span
              style={{
                fontSize: "12px",
                fontWeight: "700",
                color: "#8A958F",
                lineHeight: "1.65",
              }}
            >
              {item.label}
            </span>

            <span
              style={{
                fontSize: "13px",
                color: "#444",
                lineHeight: "1.65",
                wordBreak: "keep-all",
                overflowWrap: "break-word",
              }}
            >
              {item.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

function CheckRow({ label, pass, delay }) {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setVisible(true), delay);

    return () => clearTimeout(timer);
  }, [delay]);

  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        gap: "10px",
        padding: "10px 0",
        borderBottom: "1px solid #f0f0f0",
        opacity: visible ? 1 : 0,
        transform: visible ? "translateY(0)" : "translateY(8px)",
        transition: "opacity 0.35s ease, transform 0.35s ease",
      }}
    >
      <div
        style={{
          width: "22px",
          height: "22px",
          borderRadius: "50%",
          background: pass ? "#EDFBF4" : "#FFF1EF",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          fontSize: "12px",
          color: pass ? "#1A9E5C" : "#E8341C",
          flexShrink: 0,
        }}
      >
        <Icon name={pass ? "check-green" : "close"} size={12} />
      </div>

      <span style={{ fontSize: "14px", color: "#444", flex: 1 }}>
        {label}
      </span>

      <span
        style={{
          fontSize: "12px",
          fontWeight: "600",
          color: pass ? "#1A9E5C" : "#E8341C",
        }}
      >
        {pass ? "통과" : "감지"}
      </span>
    </div>
  );
}

export default function Result() {
  const { id } = useParams();
  const { state } = useLocation();
  const navigate = useNavigate();

  const [result, setResult] = useState(state?.result || null);
  const [loading, setLoading] = useState(!state?.result);
  const [mounted, setMounted] = useState(false);
  const [showReportConfirm, setShowReportConfirm] = useState(false);
  const [reporting, setReporting] = useState(false);

  const isLoggedIn =
    localStorage.getItem("isLoggedIn") === "true" &&
    Boolean(localStorage.getItem("access_token"));

  const moveToLogin = () => {
    alert("로그인 후 이용가능합니다.");
    navigate("/login");
  };

  useEffect(() => {
    if (!state?.result && id) {
      const fetchResult = async () => {
        try {
          const response = await api.get(`/history/${id}`);
          setResult(response.data);
        } catch (err) {
          if (err.response?.status === 401) {
            if (isLoggedIn) {
              navigate("/login");
            } else {
              alert("검사 결과를 다시 보려면 URL을 다시 검사해주세요.");
              navigate("/check");
            }
          } else {
            alert("결과를 불러올 수 없습니다.");
            navigate("/check");
          }
        } finally {
          setLoading(false);
        }
      };

      fetchResult();
    }
  }, [id, state, navigate]);

  useEffect(() => {
    const timer = setTimeout(() => setMounted(true), 80);

    return () => clearTimeout(timer);
  }, []);

  if (loading) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: "#F7F7F7",
        }}
      >
        <p style={{ color: "#888" }}>결과 불러오는 중...</p>
      </div>
    );
  }

  if (!result) {
    return null;
  }

  const rawRiskScore = Number(result.risk_score);
  const score = Number.isFinite(rawRiskScore)
    ? Math.round(rawRiskScore * 100)
    : 0;

  const levelMap = {
    phishing: "높음",
    suspicious: "보통",
    safe: "낮음",
  };

  const level = levelMap[result.prediction_label] ?? "보통";
  const cfg = LEVEL_CONFIG[level];
  const reasonItems = parseReason(result.reason);

  const checks = [
    {
      label: "SSL 인증서 (https)",
      pass: result.url?.startsWith("https"),
    },
    {
      label: "피싱 패턴 탐지",
      pass: result.prediction_label === "safe",
    },
    {
      label: "고위험 판정",
      pass: result.prediction_label !== "phishing",
    },
    {
      label: "의심 패턴 없음",
      pass: result.prediction_label === "safe",
    },
  ];

  const handleReportUrl = async () => {
    if (!isLoggedIn) {
      setShowReportConfirm(false);
      moveToLogin();
      return;
    }

    if (!result?.url) {
      alert("신고할 URL이 없습니다.");
      return;
    }

    try {
      setReporting(true);

      await api.post("/report", {
        url: result.url,
        scan_result_id: result.id,
      });

      alert("URL 신고가 접수되었습니다.");
      setShowReportConfirm(false);
    } catch (err) {
      console.error(err);

      if (err.response?.status === 401) {
        alert("로그인이 필요합니다.");
        navigate("/login");
      } else {
        alert("URL 신고 중 오류가 발생했습니다.");
      }
    } finally {
      setReporting(false);
    }
  };

  const handleOpenDetailReport = () => {
    if (!isLoggedIn) {
      moveToLogin();
      return;
    }

    navigate(`/report/${result.id}`, { state: { result } });
  };

  const handleOpenReportConfirm = () => {
    if (!isLoggedIn) {
      moveToLogin();
      return;
    }

    setShowReportConfirm(true);
  };

  return (
      <>
        <Header />
    
        <div
          style={{
            minHeight: "calc(100vh - 73px)",
            background: "#F7F7F7",
            display: "flex",
            alignItems: "flex-start",
            justifyContent: "center",
            padding: "40px 20px 60px",
            fontFamily: "'Pretendard', 'Apple SD Gothic Neo', sans-serif",
          }}
        >
      <div
        style={{
          width: "100%",
          maxWidth: "400px",
          opacity: mounted ? 1 : 0,
          transform: mounted ? "translateY(0)" : "translateY(16px)",
          transition: "opacity 0.5s ease, transform 0.5s ease",
        }}
      >
        <UrlCard url={result.url} color={cfg.color} />

        <div
          style={{
            background: cfg.bg,
            borderRadius: "20px",
            padding: "32px 28px 28px",
            marginBottom: "16px",
            border: `1.5px solid ${cfg.trackColor}`,
            textAlign: "center",
          }}
        >
          <div style={{ marginBottom: "20px" }}>
            <span
              style={{
                display: "inline-block",
                background: cfg.tagBg,
                color: cfg.tagColor,
                fontSize: "12px",
                fontWeight: "700",
                padding: "4px 14px",
                borderRadius: "100px",
                letterSpacing: "0.04em",
              }}
            >
              <Icon name={cfg.icon} size={13} />&nbsp;&nbsp;{cfg.tag}
            </span>
          </div>

          <div
            style={{
              display: "flex",
              justifyContent: "center",
              marginBottom: "20px",
            }}
          >
            <GaugeRing
              score={score}
              color={cfg.color}
              trackColor={cfg.trackColor}
            />
          </div>

          <h1
            style={{
              fontSize: "22px",
              fontWeight: "700",
              color: "#111",
              margin: "0 0 10px",
            }}
          >
            위험 등급&nbsp;
            <span style={{ color: cfg.color }}>{level}</span>
          </h1>

          <p
            style={{
              fontSize: "14px",
              color: "#666",
              lineHeight: "1.65",
              margin: "0 0 12px",
            }}
          >
            {cfg.desc}
          </p>

          <ReasonCard items={reasonItems} config={cfg} />
        </div>

        <div
          style={{
            background: "#fff",
            borderRadius: "20px",
            padding: "20px 24px",
            marginBottom: "16px",
            border: "1.5px solid #EBEBEB",
          }}
        >
          <p
            style={{
              fontSize: "13px",
              fontWeight: "600",
              color: "#999",
              letterSpacing: "0.06em",
              margin: "0 0 4px",
              textTransform: "uppercase",
            }}
          >
            보안 검사 항목
          </p>

          {checks.map((check, index) => (
            <CheckRow
              key={check.label}
              label={check.label}
              pass={check.pass}
              delay={300 + index * 100}
            />
          ))}
        </div>

        <div
          style={{
            fontSize: "11px",
            color: "#bbb",
            textAlign: "center",
            marginBottom: "16px",
            lineHeight: "1.8",
          }}
        >
          {result.model_version && (
            <span>모델: {result.model_version}&nbsp;·&nbsp;</span>
          )}

          <span>
            검사 시각: {new Date(result.created_at).toLocaleString("ko-KR")}
          </span>
        </div>

        <button
          onClick={handleOpenDetailReport}
          style={{
            width: "100%",
            padding: "16px",
            borderRadius: "14px",
            border: "none",
            background: cfg.color,
            color: "#fff",
            fontSize: "16px",
            fontWeight: "600",
            cursor: "pointer",
            boxShadow: `0 4px 20px ${cfg.color}44`,
          }}
        >
          상세 리포트 보기 →
        </button>

        <button
          onClick={handleOpenReportConfirm}
          style={{
            width: "100%",
            padding: "14px",
            borderRadius: "14px",
            border: "1.5px solid #E0E0E0",
            background: "transparent",
            color: "#888",
            fontSize: "15px",
            fontWeight: "500",
            cursor: "pointer",
            marginTop: "10px",
          }}
        >
          신고하기
        </button>

        <button
          onClick={() => navigate("/check")}
          style={{
            width: "100%",
            padding: "14px",
            borderRadius: "14px",
            border: "1.5px solid #E0E0E0",
            background: "transparent",
            color: "#888",
            fontSize: "15px",
            fontWeight: "500",
            cursor: "pointer",
            marginTop: "10px",
          }}
        >
          뒤로가기
        </button>
      </div>

      {showReportConfirm && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0, 0, 0, 0.45)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 9999,
            padding: "20px",
          }}
          onClick={() => {
            if (!reporting) {
              setShowReportConfirm(false);
            }
          }}
        >
          <div
            style={{
              width: "100%",
              maxWidth: "340px",
              background: "#fff",
              borderRadius: "20px",
              padding: "26px 24px",
              textAlign: "center",
              boxShadow: "0 12px 40px rgba(0,0,0,0.18)",
            }}
            onClick={(event) => event.stopPropagation()}
          >
            <p
              style={{
                fontSize: "18px",
                fontWeight: "700",
                color: "#111",
                margin: "0 0 10px",
              }}
            >
              해당 URL을 신고하시겠습니까?
            </p>

            <p
              style={{
                fontSize: "12px",
                color: "#777",
                wordBreak: "break-all",
                lineHeight: "1.5",
                margin: "0 0 22px",
              }}
            >
              {result.url}
            </p>

            <div style={{ display: "flex", gap: "10px" }}>
              <button
                onClick={handleReportUrl}
                disabled={reporting}
                style={{
                  flex: 1,
                  padding: "13px 0",
                  borderRadius: "12px",
                  border: "none",
                  background: cfg.color,
                  color: "#fff",
                  fontSize: "15px",
                  fontWeight: "700",
                  cursor: reporting ? "not-allowed" : "pointer",
                  opacity: reporting ? 0.7 : 1,
                }}
              >
                {reporting ? "신고 중..." : "예"}
              </button>

              <button
                onClick={() => setShowReportConfirm(false)}
                disabled={reporting}
                style={{
                  flex: 1,
                  padding: "13px 0",
                  borderRadius: "12px",
                  border: "1.5px solid #ddd",
                  background: "#fff",
                  color: "#555",
                  fontSize: "15px",
                  fontWeight: "700",
                  cursor: reporting ? "not-allowed" : "pointer",
                }}
              >
                아니오
              </button>
            </div>
          </div>
        </div>
            )}
            </div>
          </>
        );
        }