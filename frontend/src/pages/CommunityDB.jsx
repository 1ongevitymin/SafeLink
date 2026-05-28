import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Chart,
  LineElement,
  PointElement,
  LineController,
  CategoryScale,
  LinearScale,
  Tooltip,
  Filler,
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
  Tooltip,
  Filler
);

const COMMUNITY_DB_API = "/dashboard/community-db";

const POLICY_STYLE = {
  blacklist: {
    label: "블랙리스트",
    eyebrow: "DANGER LIST",
    icon: "siren",
    color: "#c73d3d",
    dot: "#d35353",
    background: "#fff1f1",
    border: "#f2caca",
  },
  whitelist: {
    label: "화이트리스트",
    eyebrow: "TRUST LIST",
    icon: "shield",
    color: "#18814d",
    dot: "#3b9362",
    background: "#eefaf3",
    border: "#cae7d4",
  },
};

const formatDate = (dateString) => {
  if (!dateString) {
    return "-";
  }

  const date = new Date(dateString);

  if (Number.isNaN(date.getTime())) {
    return dateString;
  }

  return date.toLocaleDateString("ko-KR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
};

const normalizeItem = (item, defaultType) => ({
  id: item?.id ?? null,
  pattern: item?.pattern ?? "",
  policyType: item?.policy_type ?? defaultType,
  description: item?.description ?? "",
  createdAt: item?.created_at ?? "",
});

const normalizeCommunityData = (data) => ({
  blacklistCount: Number(data?.blacklist_count ?? 0),
  whitelistCount: Number(data?.whitelist_count ?? 0),

  recentBlacklist: Array.isArray(data?.recent_blacklist)
    ? data.recent_blacklist.map((item) => normalizeItem(item, "blacklist"))
    : [],

  recentWhitelist: Array.isArray(data?.recent_whitelist)
    ? data.recent_whitelist.map((item) => normalizeItem(item, "whitelist"))
    : [],
});

function StatCard({
  icon,
  title,
  value,
  suffix,
  description,
  accentColor,
  accentBackground,
}) {
  return (
    <div style={styles.statCard}>
      <div
        style={{
          ...styles.statIcon,
          background: accentBackground,
        }}
      >
        {icon}
      </div>

      <p style={styles.statTitle}>{title}</p>

      <div style={styles.statValueRow}>
        <span
          style={{
            ...styles.statValue,
            color: accentColor,
          }}
        >
          {value}
        </span>

        <span style={styles.statSuffix}>{suffix}</span>
      </div>

      <p style={styles.statDescription}>{description}</p>
    </div>
  );
}

function PolicyList({ title, description, items, type }) {
  const policyStyle = POLICY_STYLE[type];

  return (
    <section style={styles.policyCard}>
      <div style={styles.policyHeader}>
        <div style={styles.policyTitleArea}>
          <p style={styles.cardEyebrow}>{policyStyle.eyebrow}</p>
          <h2 style={styles.policyCardTitle}>{title}</h2>
        </div>

        <span
          style={{
            ...styles.policyPill,
            color: policyStyle.color,
            background: policyStyle.background,
            borderColor: policyStyle.border,
          }}
        >
          {policyStyle.icon} {policyStyle.label}
        </span>
      </div>

      <p style={styles.policyCardDescription}>{description}</p>

      {items.length === 0 ? (
        <div style={styles.emptyBox}>
          <Icon name="empty" size={27} style={{opacity:0.62}} />
          <p style={styles.emptyText}>표시할 URL이 없습니다.</p>
        </div>
      ) : (
        <div style={styles.policyList}>
          {items.map((item, index) => (
            <div
              key={item.id ?? `${type}-${item.pattern}-${index}`}
              style={styles.policyItem}
            >
              <span
                style={{
                  ...styles.policyDot,
                  background: policyStyle.dot,
                }}
              />

              <div style={styles.policyContent}>
                <p style={styles.policyPattern}>{item.pattern || "-"}</p>

                {item.description && (
                  <p
                    style={styles.policyDescription}
                    title={item.description}
                  >
                    {item.description}
                  </p>
                )}

                <p style={styles.policyDate}>
                  등록일 {formatDate(item.createdAt)}
                </p>
              </div>

              <span
                style={{
                  ...styles.smallPolicyBadge,
                  color: policyStyle.color,
                  background: policyStyle.background,
                }}
              >
                {policyStyle.label}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function PolicyLineChart({ data }) {
  const canvasRef = useRef(null);
  const chartRef = useRef(null);

  useEffect(() => {
    if (!canvasRef.current) {
      return undefined;
    }

    chartRef.current?.destroy();

    chartRef.current = new Chart(canvasRef.current, {
      type: "line",
      data: {
        labels: ["전체 등록", "블랙리스트", "화이트리스트"],
        datasets: [
          {
            label: "등록 URL 수",
            data: [
              data.totalCount,
              data.blacklistCount,
              data.whitelistCount,
            ],
            borderColor: "#4a8c6a",
            backgroundColor: "rgba(74, 140, 106, 0.12)",
            pointBackgroundColor: ["#4a8c6a", "#d35353", "#3b9362"],
            pointBorderColor: "#ffffff",
            pointBorderWidth: 2,
            pointRadius: 7,
            pointHoverRadius: 9,
            borderWidth: 3,
            tension: 0.3,
            fill: true,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,

        interaction: {
          intersect: false,
          mode: "index",
        },

        plugins: {
          tooltip: {
            callbacks: {
              label: (context) =>
                ` ${Number(context.parsed.y).toLocaleString()}건`,
            },
          },
        },

        scales: {
          x: {
            ticks: {
              color: "#527361",
              font: {
                size: 12,
                weight: "600",
              },
            },

            grid: {
              display: false,
            },
          },

          y: {
            beginAtZero: true,

            ticks: {
              color: "#527361",
              font: {
                size: 12,
              },
              callback: (value) => Number(value).toLocaleString(),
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

export default function CommunityDB() {
  const navigate = useNavigate();

  const [communityData, setCommunityData] = useState({
    blacklistCount: 0,
    whitelistCount: 0,
    recentBlacklist: [],
    recentWhitelist: [],
  });

  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState("");

  const fetchCommunityDB = async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const response = await api.get(COMMUNITY_DB_API);

      setCommunityData(normalizeCommunityData(response.data));
    } catch (err) {
      const status = err.response?.status;
      const detail = err.response?.data?.detail;

      console.error("집단 지성 DB 조회 오류:", {
        status,
        detail,
        response: err.response?.data,
      });

      if (status === 401) {
        navigate("/login", { replace: true });
        return;
      }

      setErrorMessage("집단 지성 DB 정보를 불러오지 못했습니다.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCommunityDB();
  }, []);

  const totalCount =
    communityData.blacklistCount + communityData.whitelistCount;

  const blacklistRate =
    totalCount > 0
      ? Math.round((communityData.blacklistCount / totalCount) * 100)
      : 0;

  const whitelistRate =
    totalCount > 0
      ? Math.round((communityData.whitelistCount / totalCount) * 100)
      : 0;

  const chartData = {
    totalCount,
    blacklistCount: communityData.blacklistCount,
    whitelistCount: communityData.whitelistCount,
  };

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
            공동 위협 데이터베이스
          </div>

          <h1 style={styles.title}>
            함께 수집한 링크로
            <br />
            <span style={styles.titleAccent}>더 안전하게 보호합니다</span>
          </h1>

          <p style={styles.subtitle}>
            등록된 블랙리스트와 화이트리스트 정보를 바탕으로
            <br />
            위험 링크와 신뢰 링크 현황을 확인하세요.
          </p>

          <div className="community-nav-row" style={styles.navRow}>
            <button
              type="button"
              onClick={() => navigate("/check")}
              style={styles.primaryButton}
            >
              <Icon name="search-white" size={16} /> URL 검사하기
            </button>

            <button
              type="button"
              onClick={() => navigate("/dashboard")}
              style={styles.secondaryButton}
            >
              <Icon name="chart-green" size={16} /> 내 대시보드
            </button>
          </div>
        </section>

        {loading && (
          <section style={styles.loadingCard}>
            <span style={styles.spinner} />
            <p style={styles.loadingText}>
              집단 지성 DB 정보를 불러오는 중입니다...
            </p>
          </section>
        )}

        {!loading && errorMessage && (
          <section style={styles.errorCard}>
            <Icon name="warning-error" size={28} />

            <p style={styles.errorText}>{errorMessage}</p>

            <button
              type="button"
              onClick={fetchCommunityDB}
              style={styles.retryButton}
            >
              다시 시도
            </button>
          </section>
        )}

        {!loading && !errorMessage && (
          <>
            <section className="community-stats-grid" style={styles.statsGrid}>
              <StatCard
                icon="🗂️"
                title="전체 등록 URL"
                value={totalCount.toLocaleString()}
                suffix="건"
                description="누적 정책 등록 URL"
                accentColor="#287456"
                accentBackground="#daf0e2"
              />

              <StatCard
                icon={<Icon name="siren" size={25} />}
                title="블랙리스트"
                value={communityData.blacklistCount.toLocaleString()}
                suffix="건"
                description={`${blacklistRate}% 위험 대상`}
                accentColor="#c73d3d"
                accentBackground="#fde4e4"
              />

              <StatCard
                icon={<Icon name="shield" size={25} />}
                title="화이트리스트"
                value={communityData.whitelistCount.toLocaleString()}
                suffix="건"
                description={`${whitelistRate}% 신뢰 대상`}
                accentColor="#3b8d61"
                accentBackground="#daf0e2"
              />
            </section>

            <section style={styles.card}>
              <div style={styles.cardHeader}>
                <div>
                  <p style={styles.cardEyebrow}>POLICY STATUS</p>
                  <h2 style={styles.cardTitle}>정책 등록 비율</h2>
                </div>

                <div style={styles.totalPill}>
                  총 {totalCount.toLocaleString()}건
                </div>
              </div>

              <div className="community-rate-grid" style={styles.rateGrid}>
                <div
                  style={{
                    ...styles.rateCard,
                    background: "#fff1f1",
                    borderColor: "#f2caca",
                  }}
                >
                  <Icon name="siren" size={25} />

                  <div>
                    <p
                      style={{
                        ...styles.rateValue,
                        color: "#c73d3d",
                      }}
                    >
                      {blacklistRate}%
                    </p>

                    <p style={styles.rateLabel}>블랙리스트 비율</p>
                  </div>
                </div>

                <div
                  style={{
                    ...styles.rateCard,
                    background: "#eefaf3",
                    borderColor: "#cae7d4",
                  }}
                >
                  <Icon name="shield" size={25} />

                  <div>
                    <p
                      style={{
                        ...styles.rateValue,
                        color: "#18814d",
                      }}
                    >
                      {whitelistRate}%
                    </p>

                    <p style={styles.rateLabel}>화이트리스트 비율</p>
                  </div>
                </div>
              </div>
            </section>

            <div className="community-policy-grid">
              <PolicyList
                title="최근 블랙리스트 URL"
                description="위험 대상으로 등록된 최근 URL 목록입니다."
                items={communityData.recentBlacklist}
                type="blacklist"
              />

              <PolicyList
                title="최근 화이트리스트 URL"
                description="신뢰 대상으로 등록된 최근 URL 목록입니다."
                items={communityData.recentWhitelist}
                type="whitelist"
              />
            </div>

            <section style={styles.card}>
              <div style={styles.cardHeader}>
                <div>
                  <p style={styles.cardEyebrow}>DATABASE LINE</p>
                  <h2 style={styles.cardTitle}>정책 URL 현황</h2>
                </div>
              </div>

              <p style={styles.cardDescription}>
                전체 등록 URL과 블랙리스트, 화이트리스트 등록 수를
                선그래프로 비교합니다.
              </p>

              <PolicyLineChart data={chartData} />
            </section>
          </>
        )}
      </main>

      <style>{`
        .community-policy-grid {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 18px;
          align-items: start;
          animation: communityFadeUp 0.45s 0.14s ease both;
        }

        @media (max-width: 900px) {
          .community-policy-grid {
            grid-template-columns: 1fr;
          }

          .community-stats-grid {
            grid-template-columns: 1fr !important;
          }
        }

        @media (max-width: 620px) {
          .community-rate-grid {
            grid-template-columns: 1fr !important;
          }

          .community-nav-row {
            flex-direction: column;
          }
        }

        @keyframes communityFadeUp {
          from {
            opacity: 0;
            transform: translateY(18px);
          }

          to {
            opacity: 1;
            transform: translateY(0);
          }
        }

        @keyframes communityPulse {
          0%, 100% {
            opacity: 1;
          }

          50% {
            opacity: 0.38;
          }
        }

        @keyframes communitySpin {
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
    maxWidth: "1120px",
    margin: "0 auto",
    padding: "54px 24px 70px",
    display: "flex",
    flexDirection: "column",
    gap: "20px",
  },

  hero: {
    textAlign: "center",
    marginBottom: "10px",
    animation: "communityFadeUp 0.45s ease both",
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
    animation: "communityPulse 1.8s ease infinite",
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
    lineHeight: 1.7,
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
    color: "#ffffff",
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
    animation: "communityFadeUp 0.45s 0.08s ease both",
  },

  statCard: {
    background: "rgba(255,255,255,0.93)",
    border: "1px solid #d8edd8",
    borderRadius: "20px",
    padding: "21px",
    boxShadow: "0 5px 22px rgba(74,140,106,0.08)",
    minWidth: 0,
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
    fontSize: "31px",
    fontWeight: "900",
    letterSpacing: "-1px",
    wordBreak: "break-all",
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
    animation: "communityFadeUp 0.45s 0.12s ease both",
  },

  cardHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "flex-start",
    gap: "14px",
    marginBottom: "17px",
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

  rateGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
    gap: "12px",
  },

  rateCard: {
    borderRadius: "15px",
    border: "1px solid",
    display: "flex",
    alignItems: "center",
    gap: "13px",
    padding: "17px",
  },

  rateIcon: {
    fontSize: "25px",
  },

  rateValue: {
    margin: "0 0 4px",
    fontSize: "25px",
    fontWeight: "800",
  },

  rateLabel: {
    margin: 0,
    color: "#577765",
    fontSize: "13px",
  },

  policyCard: {
    background: "rgba(255,255,255,0.93)",
    border: "1px solid #d8edd8",
    borderRadius: "24px",
    padding: "24px",
    boxShadow: "0 8px 32px rgba(74,140,106,0.10)",
    minWidth: 0,
  },

  policyHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "flex-start",
    gap: "10px",
    marginBottom: "14px",
  },

  policyTitleArea: {
    minWidth: 0,
  },

  policyCardTitle: {
    margin: 0,
    color: "#1a4a30",
    fontSize: "18px",
    fontWeight: "800",
    lineHeight: 1.4,
  },

  policyPill: {
    flexShrink: 0,
    padding: "7px 10px",
    borderRadius: "999px",
    border: "1px solid",
    fontSize: "11px",
    fontWeight: "700",
    whiteSpace: "nowrap",
  },

  policyCardDescription: {
    color: "#658674",
    fontSize: "13px",
    margin: "0 0 17px",
    lineHeight: 1.6,
  },

  policyList: {
    display: "flex",
    flexDirection: "column",
    gap: "8px",
    maxHeight: "420px",
    overflowY: "auto",
    paddingRight: "3px",
  },

  policyItem: {
    display: "flex",
    alignItems: "flex-start",
    gap: "10px",
    padding: "13px",
    borderRadius: "13px",
    background: "#f4fbf6",
    border: "1px solid #e0efe6",
  },

  policyDot: {
    width: "9px",
    height: "9px",
    borderRadius: "50%",
    flexShrink: 0,
    marginTop: "6px",
  },

  policyContent: {
    flex: 1,
    minWidth: 0,
  },

  policyPattern: {
    color: "#1c4631",
    fontSize: "13px",
    fontWeight: "700",
    margin: "0 0 5px",
    wordBreak: "break-all",
    lineHeight: 1.45,
  },

  policyDescription: {
    color: "#668775",
    fontSize: "12px",
    margin: "0 0 5px",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
  },

  policyDate: {
    color: "#8aa497",
    fontSize: "11px",
    margin: 0,
  },

  smallPolicyBadge: {
    padding: "5px 8px",
    borderRadius: "999px",
    fontSize: "10px",
    fontWeight: "700",
    flexShrink: 0,
    whiteSpace: "nowrap",
  },

  chartWrapper: {
    height: "280px",
    position: "relative",
  },

  cardDescription: {
    color: "#658674",
    fontSize: "14px",
    margin: "-7px 0 19px",
    lineHeight: 1.6,
  },

  emptyBox: {
    height: "126px",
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
    fontSize: "27px",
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
    animation: "communitySpin 0.75s linear infinite",
  },

  loadingText: {
    color: "#658674",
    fontSize: "14px",
    margin: 0,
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