import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Chart,
  LineElement,
  PointElement,
  LineController,
  CategoryScale,
  LinearScale,
  Filler,
  Tooltip,
} from "chart.js";
import Header from "../components/Header";
import api from "../api/axios";
import Icon from '../components/Icon'

Chart.register(
  LineElement,
  PointElement,
  LineController,
  CategoryScale,
  LinearScale,
  Filler,
  Tooltip
);

const formatWeekRange = (week) => {
  if (!week) {
    return "-";
  }

  const match = /^(\d{4})-W(\d{1,2})$/.exec(week);

  if (!match) {
    return week;
  }

  const year = Number(match[1]);
  const weekNumber = Number(match[2]);

  const januaryFourth = new Date(Date.UTC(year, 0, 4));
  const dayOfWeek = januaryFourth.getUTCDay() || 7;

  const firstMonday = new Date(januaryFourth);
  firstMonday.setUTCDate(januaryFourth.getUTCDate() - dayOfWeek + 1);

  const startDate = new Date(firstMonday);
  startDate.setUTCDate(firstMonday.getUTCDate() + (weekNumber - 1) * 7);

  const endDate = new Date(startDate);
  endDate.setUTCDate(startDate.getUTCDate() + 6);

  const formatDate = (date) =>
    `${date.getUTCMonth() + 1}/${date.getUTCDate()}`;

  return `${formatDate(startDate)} ~ ${formatDate(endDate)}`;
};

const normalizeSummary = (data) => ({
  totalScans: Number(data?.total_scans ?? 0),
  phishingCount: Number(data?.phishing_count ?? 0),
  suspiciousCount: Number(data?.suspicious_count ?? 0),
  safeCount: Number(data?.safe_count ?? 0),
});

const normalizeWeeklyScores = (data) => {
  if (!Array.isArray(data)) {
    return [];
  }

  return data
    .map((item) => ({
      week: item?.week ?? "",
      score: Number(item?.score ?? 0),
    }))
    .filter((item) => item.week !== "");
};

const getRiskBadge = (type) => {
  switch (type) {
    case "danger":
      return {
        label: "고위험",
        color: "#c73d3d",
        background: "#fff1f1",
        border: "#f2caca",
      };
    case "warning":
      return {
        label: "중위험",
        color: "#c57800",
        background: "#fff7e8",
        border: "#f2deb8",
      };
    default:
      return {
        label: "안전",
        color: "#18814d",
        background: "#eefaf3",
        border: "#cae7d4",
      };
  }
};

function StatCard({ icon, title, value, suffix, description, accent }) {
  return (
    <div style={styles.statCard}>
      <div style={{ ...styles.statIcon, background: accent.background }}>
        {icon}
      </div>

      <p style={styles.statTitle}>{title}</p>

      <div style={styles.statValueRow}>
        <span style={{ ...styles.statValue, color: accent.color }}>
          {value}
        </span>
        <span style={styles.statSuffix}>{suffix}</span>
      </div>

      <p style={styles.statDescription}>{description}</p>
    </div>
  );
}

function WeeklyBars({ data }) {
  return (
    <div style={styles.weeklyBars}>
      {data.map(({ week, score }) => {
        const barColor =
          score >= 85 ? "#3b8d61" : score >= 75 ? "#c78922" : "#ca4e4e";

        return (
          <div key={week} style={styles.weeklyBarRow}>
            <span style={styles.weekLabel}>{formatWeekRange(week)}</span>

            <div style={styles.barTrack}>
              <div
                style={{
                  ...styles.barFill,
                  width: `${Math.max(0, Math.min(score, 100))}%`,
                  background: barColor,
                }}
              />
            </div>

            <span style={styles.weekScore}>{score.toFixed(1)}</span>
          </div>
        );
      })}
    </div>
  );
}

function ScoreLineChart({ data }) {
  const canvasRef = useRef(null);
  const chartRef = useRef(null);

  useEffect(() => {
    if (!canvasRef.current || data.length === 0) {
      return undefined;
    }

    chartRef.current?.destroy();

    chartRef.current = new Chart(canvasRef.current, {
      type: "line",
      data: {
        labels: data.map((item) => formatWeekRange(item.week)),
        datasets: [
          {
            data: data.map((item) => item.score),
            borderColor: "#4a8c6a",
            backgroundColor: "rgba(74, 140, 106, 0.10)",
            pointBackgroundColor: "#4a8c6a",
            pointBorderColor: "#ffffff",
            pointBorderWidth: 2,
            pointRadius: 5,
            pointHoverRadius: 7,
            borderWidth: 2.5,
            tension: 0.35,
            fill: true,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: {
          mode: "index",
          intersect: false,
        },
        plugins: {
          tooltip: {
            callbacks: {
              label: (context) => ` 안전 점수 ${context.parsed.y.toFixed(1)}점`,
            },
          },
        },
        scales: {
          x: {
            ticks: {
              color: "#527361",
              font: { size: 12 },
            },
            grid: {
              display: false,
            },
          },
          y: {
            min: 0,
            max: 100,
            ticks: {
              stepSize: 20,
              color: "#527361",
              font: { size: 12 },
              callback: (value) => `${value}점`,
            },
            grid: {
              color: "rgba(74, 140, 106, 0.13)",
            },
          },
        },
      },
    });

    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [data]);

  return (
    <div style={styles.chartWrapper}>
      <canvas ref={canvasRef} />
    </div>
  );
}

export default function Dashboard() {
  const navigate = useNavigate();

  const [summary, setSummary] = useState(null);
  const [weeklyScores, setWeeklyScores] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState("");

  const fetchDashboardData = async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const [summaryResponse, weeklyResponse] = await Promise.all([
        api.get("/dashboard/summary"),
        api.get("/dashboard/weekly-score"),
      ]);

      setSummary(normalizeSummary(summaryResponse.data));
      setWeeklyScores(normalizeWeeklyScores(weeklyResponse.data?.data));
    } catch (err) {
      const status = err.response?.status;
      const detail = err.response?.data?.detail;

      console.error("대시보드 조회 오류:", {
        status,
        detail,
        response: err.response?.data,
      });

      if (status === 401) {
        navigate("/login", { replace: true });
        return;
      }

      setErrorMessage("대시보드 데이터를 불러오지 못했습니다.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const safetyScore =
    summary && summary.totalScans > 0
      ? Math.round(
          ((summary.safeCount + summary.suspiciousCount * 0.5) /
            summary.totalScans) *
            100
        )
      : 0;

  const latestWeeklyScore =
    weeklyScores.length > 0
      ? weeklyScores[weeklyScores.length - 1].score.toFixed(1)
      : "-";

  const latestWeeklyPeriod =
    weeklyScores.length > 0
      ? formatWeekRange(weeklyScores[weeklyScores.length - 1].week)
      : "검사 기록 없음";

  const dangerBadge = getRiskBadge("danger");
  const warningBadge = getRiskBadge("warning");
  const safeBadge = getRiskBadge("safe");

  return (
    <div style={styles.root}>
      <div style={styles.bgCircle1} />
      <div style={styles.bgCircle2} />
      <div style={styles.bgDots} />

      <Header logoTo="/" />

      <main style={styles.main}>
        <section style={styles.hero}>
          <div style={styles.badge}>
            <span style={styles.badgeDot} />
            검사 결과 통계
          </div>

          <h1 style={styles.title}>
            나의 URL 검사 결과를
            <br />
            <span style={styles.titleAccent}>한눈에 확인하세요</span>
          </h1>

          <p style={styles.subtitle}>
            검사 기록을 바탕으로 위험 탐지 현황과 주별 안전 점수를 분석합니다.
          </p>

          <div style={styles.navRow}>
            <button
              type="button"
              onClick={() => navigate("/check")}
              style={styles.primaryButton}
            >
              <Icon name="search-white" size={16} /> URL 검사하기
            </button>

            <button
              type="button"
              onClick={() => navigate("/communitydb")}
              style={styles.secondaryButton}
            >
              <Icon name="link-green" size={16} /> 집단 지성 DB
            </button>
          </div>
        </section>

        {loading && (
          <section style={styles.loadingCard}>
            <span style={styles.spinner} />
            <p style={styles.loadingText}>대시보드 데이터를 불러오는 중입니다...</p>
          </section>
        )}

        {!loading && errorMessage && (
          <section style={styles.errorCard}>
            <Icon name="warning-error" size={28} style={{opacity:1}} />
            <p style={styles.errorText}>{errorMessage}</p>
            <button
              type="button"
              onClick={fetchDashboardData}
              style={styles.retryButton}
            >
              다시 시도
            </button>
          </section>
        )}

        {!loading && !errorMessage && summary && (
          <>
            <section style={styles.statsGrid}>
              <StatCard
                icon={<Icon name="clipboard" size={18} />}
                title="전체 검사"
                value={summary.totalScans.toLocaleString()}
                suffix="건"
                description="누적 URL 검사 횟수"
                accent={{ color: "#287456", background: "#daf0e2" }}
              />

              <StatCard
                icon={<Icon name="siren" size={18} />}
                title="위험 탐지"
                value={summary.phishingCount.toLocaleString()}
                suffix="건"
                description="고위험 피싱 URL"
                accent={{ color: "#c73d3d", background: "#fde4e4" }}
              />

              <StatCard
                icon={<Icon name="shield" size={18} />}
                title="내 안전 점수"
                value={safetyScore}
                suffix="점"
                description="100점 기준 종합 점수"
                accent={{ color: "#3b8d61", background: "#daf0e2" }}
              />
            </section>

            <section style={styles.card}>
              <div style={styles.cardHeader}>
                <div>
                  <p style={styles.cardEyebrow}>RISK SUMMARY</p>
                  <h2 style={styles.cardTitle}>판정 결과 분포</h2>
                </div>

                <div style={styles.totalPill}>
                  총 {summary.totalScans.toLocaleString()}건
                </div>
              </div>

              <div style={styles.riskGrid}>
                {[
                  {
                    label: dangerBadge.label,
                    value: summary.phishingCount,
                    badge: dangerBadge,
                  },
                  {
                    label: warningBadge.label,
                    value: summary.suspiciousCount,
                    badge: warningBadge,
                  },
                  {
                    label: safeBadge.label,
                    value: summary.safeCount,
                    badge: safeBadge,
                  },
                ].map(({ label, value, badge }) => (
                  <div
                    key={label}
                    style={{
                      ...styles.riskCard,
                      background: badge.background,
                      borderColor: badge.border,
                    }}
                  >
                    <p style={{ ...styles.riskValue, color: badge.color }}>
                      {value.toLocaleString()}건
                    </p>
                    <p style={styles.riskLabel}>{label}</p>
                  </div>
                ))}
              </div>
            </section>

            <section style={styles.card}>
              <div style={styles.cardHeader}>
                <div>
                  <p style={styles.cardEyebrow}>WEEKLY SCORE</p>
                  <h2 style={styles.cardTitle}>주별 안전 점수</h2>
                </div>

                <div style={styles.weekScorePill}>
                  <span style={styles.weekScorePeriod}>{latestWeeklyPeriod}</span>
                  <strong style={styles.weekScoreNumber}>
                    {latestWeeklyScore}
                  </strong>
                  <span style={styles.weekScoreUnit}>점</span>
                </div>
              </div>

              {weeklyScores.length > 0 ? (
                <WeeklyBars data={weeklyScores} />
              ) : (
                <div style={styles.emptyBox}>
                  <Icon name="empty" size={28} style={{opacity:0.62}} />
                  <p style={styles.emptyText}>표시할 주별 점수가 없습니다.</p>
                </div>
              )}
            </section>

            <section style={styles.card}>
              <div style={styles.cardHeader}>
                <div>
                  <p style={styles.cardEyebrow}>TREND ANALYSIS</p>
                  <h2 style={styles.cardTitle}>주별 안전 점수 추이</h2>
                </div>
              </div>

              <p style={styles.cardDescription}>
                검사 결과를 주 단위로 집계한 안전 점수 변화입니다.
              </p>

              {weeklyScores.length > 0 ? (
                <ScoreLineChart data={weeklyScores} />
              ) : (
                <div style={styles.emptyBox}>
                  <Icon name="trend" size={28} style={{opacity:0.62}} />
                  <p style={styles.emptyText}>그래프로 표시할 검사 기록이 없습니다.</p>
                </div>
              )}
            </section>
          </>
        )}
      </main>

      <style>{`
        @keyframes dashboardFadeUp {
          from {
            opacity: 0;
            transform: translateY(18px);
          }
          to {
            opacity: 1;
            transform: translateY(0);
          }
        }

        @keyframes dashboardPulse {
          0%, 100% {
            opacity: 1;
          }
          50% {
            opacity: 0.38;
          }
        }

        @keyframes dashboardSpin {
          to {
            transform: rotate(360deg);
          }
        }
      `}</style>
    </div>
  );
}

const styles = {
  root: {
    minHeight: "100vh",
    background: "#f0f9f3",
    fontFamily: "'Noto Sans KR', 'DM Sans', sans-serif",
    position: "relative",
    overflow: "hidden",
  },

  bgCircle1: {
    position: "fixed",
    top: "-120px",
    right: "-120px",
    width: "480px",
    height: "480px",
    borderRadius: "50%",
    background: "radial-gradient(circle, #b8e0c8 0%, transparent 70%)",
    opacity: 0.5,
    pointerEvents: "none",
  },

  bgCircle2: {
    position: "fixed",
    bottom: "-100px",
    left: "-80px",
    width: "360px",
    height: "360px",
    borderRadius: "50%",
    background: "radial-gradient(circle, #c8ebd8 0%, transparent 70%)",
    opacity: 0.42,
    pointerEvents: "none",
  },

  bgDots: {
    position: "fixed",
    inset: 0,
    backgroundImage: "radial-gradient(#4a8c6a18 1px, transparent 1px)",
    backgroundSize: "28px 28px",
    pointerEvents: "none",
  },

  main: {
    position: "relative",
    zIndex: 1,
    maxWidth: "900px",
    margin: "0 auto",
    padding: "54px 24px 70px",
    display: "flex",
    flexDirection: "column",
    gap: "20px",
  },

  hero: {
    textAlign: "center",
    marginBottom: "10px",
    animation: "dashboardFadeUp 0.45s ease both",
  },

  badge: {
    display: "inline-flex",
    alignItems: "center",
    gap: "7px",
    padding: "6px 16px",
    background: "#c8ebd8",
    border: "1px solid #a0d4b8",
    borderRadius: "999px",
    fontSize: "12px",
    fontWeight: "700",
    color: "#2d6b4a",
    marginBottom: "18px",
  },

  badgeDot: {
    width: "7px",
    height: "7px",
    borderRadius: "50%",
    background: "#4a8c6a",
    animation: "dashboardPulse 1.8s ease infinite",
  },

  title: {
    fontSize: "clamp(29px, 4vw, 42px)",
    fontWeight: "900",
    color: "#1a4a30",
    lineHeight: 1.24,
    margin: "0 0 13px",
    letterSpacing: "-1px",
  },

  titleAccent: {
    color: "#4a8c6a",
  },

  subtitle: {
    margin: "0 auto",
    color: "#5a8a6a",
    fontSize: "15px",
    lineHeight: 1.65,
  },

  navRow: {
    display: "flex",
    justifyContent: "center",
    gap: "10px",
    marginTop: "25px",
  },

  primaryButton: {
    border: "none",
    borderRadius: "12px",
    padding: "13px 22px",
    background: "linear-gradient(135deg, #4a8c6a, #3a7a5a)",
    color: "#fff",
    fontWeight: "700",
    fontSize: "14px",
    cursor: "pointer",
    boxShadow: "0 4px 15px rgba(74,140,106,0.25)",
    fontFamily: "inherit",
  },

  secondaryButton: {
    border: "1px solid #b8d8c8",
    borderRadius: "12px",
    padding: "13px 22px",
    background: "#ffffff",
    color: "#37684e",
    fontWeight: "700",
    fontSize: "14px",
    cursor: "pointer",
    fontFamily: "inherit",
  },

  statsGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
    gap: "14px",
    animation: "dashboardFadeUp 0.45s 0.08s ease both",
  },

  statCard: {
    background: "rgba(255,255,255,0.93)",
    border: "1px solid #d8edd8",
    borderRadius: "20px",
    padding: "21px",
    boxShadow: "0 5px 22px rgba(74,140,106,0.08)",
  },

  statIcon: {
    width: "42px",
    height: "42px",
    borderRadius: "13px",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    fontSize: "20px",
    marginBottom: "16px",
  },

  statTitle: {
    fontSize: "12px",
    fontWeight: "700",
    color: "#698978",
    margin: "0 0 7px",
  },

  statValueRow: {
    display: "flex",
    alignItems: "baseline",
    gap: "4px",
  },

  statValue: {
    fontSize: "35px",
    fontWeight: "900",
    letterSpacing: "-1px",
  },

  statSuffix: {
    color: "#648474",
    fontSize: "14px",
    fontWeight: "600",
  },

  statDescription: {
    margin: "7px 0 0",
    color: "#8aa497",
    fontSize: "12px",
  },

  card: {
    background: "rgba(255,255,255,0.93)",
    border: "1px solid #d8edd8",
    borderRadius: "24px",
    padding: "28px",
    boxShadow: "0 8px 32px rgba(74,140,106,0.10)",
    animation: "dashboardFadeUp 0.45s 0.12s ease both",
  },

  cardHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "flex-start",
    gap: "14px",
    marginBottom: "18px",
  },

  cardEyebrow: {
    color: "#70a287",
    fontWeight: "700",
    fontSize: "11px",
    letterSpacing: "1.2px",
    margin: "0 0 6px",
  },

  cardTitle: {
    margin: 0,
    color: "#1a4a30",
    fontSize: "20px",
    fontWeight: "800",
  },

  totalPill: {
    padding: "7px 12px",
    borderRadius: "999px",
    background: "#e8f5ee",
    color: "#4a8c6a",
    fontSize: "12px",
    fontWeight: "700",
  },

  riskGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
    gap: "12px",
  },

  riskCard: {
    border: "1px solid",
    borderRadius: "15px",
    padding: "17px",
  },

  riskValue: {
    margin: "0 0 5px",
    fontSize: "23px",
    fontWeight: "800",
  },

  riskLabel: {
    color: "#577765",
    fontSize: "13px",
    margin: 0,
  },

  weekScorePill: {
    background: "#e8f5ee",
    borderRadius: "13px",
    padding: "8px 12px",
    display: "flex",
    alignItems: "baseline",
    gap: "6px",
  },

  weekScorePeriod: {
    color: "#6a8e79",
    fontSize: "11px",
    marginRight: "5px",
  },

  weekScoreNumber: {
    color: "#327452",
    fontSize: "20px",
  },

  weekScoreUnit: {
    color: "#527361",
    fontSize: "12px",
    fontWeight: "600",
  },

  weeklyBars: {
    display: "flex",
    flexDirection: "column",
    gap: "16px",
  },

  weeklyBarRow: {
    display: "flex",
    alignItems: "center",
    gap: "13px",
  },

  weekLabel: {
    width: "100px",
    flexShrink: 0,
    color: "#527361",
    textAlign: "right",
    fontSize: "12px",
  },

  barTrack: {
    height: "10px",
    flex: 1,
    borderRadius: "999px",
    background: "#d7eadf",
    overflow: "hidden",
  },

  barFill: {
    height: "100%",
    borderRadius: "999px",
    transition: "width 0.55s ease",
  },

  weekScore: {
    width: "42px",
    color: "#426451",
    fontSize: "12px",
    fontWeight: "700",
    textAlign: "right",
  },

  cardDescription: {
    color: "#658674",
    fontSize: "14px",
    margin: "-7px 0 20px",
  },

  chartWrapper: {
    height: "270px",
    position: "relative",
  },

  emptyBox: {
    height: "130px",
    background: "#f4fbf6",
    border: "1px dashed #c8e0d0",
    borderRadius: "14px",
    display: "flex",
    flexDirection: "column",
    gap: "8px",
    alignItems: "center",
    justifyContent: "center",
  },

  emptyIcon: {
    fontSize: "28px",
    opacity: 0.62,
  },

  emptyText: {
    margin: 0,
    color: "#86a092",
    fontSize: "13px",
  },

  loadingCard: {
    height: "180px",
    borderRadius: "24px",
    background: "rgba(255,255,255,0.93)",
    border: "1px solid #d8edd8",
    display: "flex",
    flexDirection: "column",
    gap: "14px",
    alignItems: "center",
    justifyContent: "center",
  },

  spinner: {
    width: "28px",
    height: "28px",
    border: "3px solid #d7eadf",
    borderTopColor: "#4a8c6a",
    borderRadius: "50%",
    animation: "dashboardSpin 0.75s linear infinite",
  },

  loadingText: {
    color: "#658674",
    fontSize: "14px",
  },

  errorCard: {
    borderRadius: "22px",
    background: "#fff5f5",
    border: "1px solid #f0c3c3",
    display: "flex",
    flexDirection: "column",
    gap: "12px",
    alignItems: "center",
    padding: "35px 24px",
  },

  errorIcon: {
    fontSize: "28px",
  },

  errorText: {
    color: "#c04040",
    margin: 0,
    fontSize: "14px",
  },

  retryButton: {
    background: "#ffffff",
    color: "#c04040",
    border: "1px solid #e7b4b4",
    padding: "9px 17px",
    borderRadius: "9px",
    fontFamily: "inherit",
    fontWeight: "700",
    cursor: "pointer",
  },
};