import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { useNavigate } from "react-router-dom";
import Header from "../components/Header";
import api from "../api/axios";
import Icon from '../components/Icon'

const TABS = [
  { id: "summary", label: "대시보드", icon: "chart-teal" },
  { id: "users", label: "사용자 관리", icon: "user" },
  { id: "scans", label: "검사 이력", icon: "globe" },
  { id: "policies", label: "정책 관리", icon: "settings" },
  { id: "reports", label: "신고 URL", icon: "siren" },
  { id: "logs", label: "관리자 로그", icon: "receipt" },
];

const PAGE_LIMIT = 20;
const COUNT_PAGE_LIMIT = 100;
const POLICY_RENDER_LIMIT = 50;

function getErrorMessage(error, fallback) {
  const detail = error.response?.data?.detail;

  if (typeof detail === "string") {
    return detail;
  }

  if (Array.isArray(detail)) {
    return detail
      .map((item) => item?.msg)
      .filter(Boolean)
      .join(", ");
  }

  return fallback;
}

function getArray(data, ...keys) {
  if (Array.isArray(data)) {
    return data;
  }

  for (const key of keys) {
    if (Array.isArray(data?.[key])) {
      return data[key];
    }
  }

  if (Array.isArray(data?.data)) {
    return data.data;
  }

  return [];
}

function formatDate(value) {
  if (!value) {
    return "-";
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString("ko-KR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function numberText(value) {
  const number = Number(value ?? 0);
  return Number.isNaN(number) ? "-" : number.toLocaleString();
}

function percentText(value) {
  const number = Number(value ?? 0);
  return Number.isNaN(number) ? "-" : `${(number * 100).toFixed(1)}%`;
}

function timeText(value) {
  const number = Number(value ?? 0);
  return Number.isNaN(number) ? "-" : `${number.toFixed(2)} ms`;
}

function getUserStatus(user) {
  if (user?.is_blocked) {
    return "blocked";
  }

  if (user?.is_active) {
    return "active";
  }

  return "inactive";
}

function getUserStatusPayload(status, reason) {
  if (status === "blocked") {
    return {
      is_active: false,
      is_blocked: true,
      reason: reason || "관리자에 의해 차단 처리됨",
    };
  }

  if (status === "inactive") {
    return {
      is_active: false,
      is_blocked: false,
      reason: reason || "관리자에 의해 비활성 처리됨",
    };
  }

  return {
    is_active: true,
    is_blocked: false,
    reason: reason || "관리자에 의해 활성 처리됨",
  };
}

async function countPagedItems(endpoint, params = {}) {
  let skip = 0;
  let count = 0;

  while (true) {
    const response = await api.get(endpoint, {
      params: {
        ...params,
        skip,
        limit: COUNT_PAGE_LIMIT,
      },
    });

    const items = getArray(response.data, "items", "reports");

    count += items.length;

    if (items.length < COUNT_PAGE_LIMIT) {
      return count;
    }

    skip += COUNT_PAGE_LIMIT;
  }
}

async function getUserEmailMap(userIds) {
  const uniqueUserIds = [
    ...new Set(
      userIds.filter((userId) => userId !== null && userId !== undefined),
    ),
  ];
  const emailMap = {};

  if (uniqueUserIds.length === 0) {
    return emailMap;
  }

  const userResults = await Promise.allSettled(
    uniqueUserIds.map((userId) => api.get(`/admin/users/${userId}`)),
  );

  userResults.forEach((result, index) => {
    const userId = uniqueUserIds[index];

    if (result.status === "fulfilled") {
      emailMap[userId] = result.value.data?.email || "이메일 정보 없음";
    } else {
      emailMap[userId] = "이메일 조회 실패";
    }
  });

  return emailMap;
}

const BADGE_LABELS = {
  admin: "관리자",
  user: "일반 사용자",
  active: "활성",
  inactive: "비활성",
  blocked: "차단",
  safe: "안전",
  suspicious: "보통",
  phishing: "위험",
  whitelist: "화이트리스트",
  blacklist: "블랙리스트",
  pending: "미처리",
  reviewed: "검토 완료",
  accepted: "승인",
  rejected: "반려",
  exact: "정확 일치",
  domain: "도메인",
  substring: "부분 일치",
};

function Badge({ value }) {
  const normalized = String(value ?? "").toLowerCase();

  const colorClass =
    {
      active: "bg-[#eefaf3] text-[#18814d]",
      safe: "bg-[#eefaf3] text-[#18814d]",
      whitelist: "bg-[#eefaf3] text-[#18814d]",
      accepted: "bg-[#eefaf3] text-[#18814d]",

      blocked: "bg-[#fff1f1] text-[#c73d3d]",
      phishing: "bg-[#fff1f1] text-[#c73d3d]",
      blacklist: "bg-[#fff1f1] text-[#c73d3d]",
      rejected: "bg-[#fff1f1] text-[#c73d3d]",

      inactive: "bg-[#fff7e8] text-[#c57800]",
      suspicious: "bg-[#fff7e8] text-[#c57800]",
      pending: "bg-[#fff7e8] text-[#c57800]",
      reviewed: "bg-[#edf4ff] text-[#356bb0]",
    }[normalized] || "bg-[#e8f5ee] text-[#37684e]";

  return (
    <span
      className={`inline-flex whitespace-nowrap rounded-full px-3 py-1 text-xs font-bold ${colorClass}`}
    >
      {BADGE_LABELS[normalized] || value || "-"}
    </span>
  );
}

function Button({
  children,
  onClick,
  type = "button",
  variant = "default",
  disabled = false,
  className = "",
}) {
  const variantClass =
    variant === "primary"
      ? "border-[#4a8c6a] bg-[#4a8c6a] text-white hover:bg-[#3a7a5a]"
      : variant === "danger"
        ? "border-red-200 bg-red-50 text-red-600 hover:bg-red-100"
        : "border-[#d8edd8] bg-white text-[#37684e] hover:bg-[#f0f9f3]";

  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={`rounded-xl border px-4 py-2.5 text-sm font-bold transition disabled:cursor-not-allowed disabled:opacity-50 ${variantClass} ${className}`}
    >
      {children}
    </button>
  );
}

function Input({ className = "", ...props }) {
  return (
    <input
      {...props}
      className={`w-full rounded-xl border border-[#d5eadc] bg-white px-4 py-3 text-sm text-[#1a4a30] outline-none transition placeholder:text-[#94aa9e] focus:border-[#4a8c6a] ${className}`}
    />
  );
}

function Select({ className = "", children, ...props }) {
  return (
    <select
      {...props}
      className={`w-full rounded-xl border border-[#d5eadc] bg-white px-4 py-3 text-sm text-[#1a4a30] outline-none transition focus:border-[#4a8c6a] ${className}`}
    >
      {children}
    </select>
  );
}

function LoadingBox({ text }) {
  return (
    <div className="flex min-h-[170px] flex-col items-center justify-center gap-4 rounded-2xl border border-[#e0efe6] bg-[#f4fbf6]">
      <div className="h-8 w-8 animate-spin rounded-full border-[3px] border-[#d7eadf] border-t-[#4a8c6a]" />
      <p className="text-sm font-semibold text-[#658674]">{text}</p>
    </div>
  );
}

function ErrorBox({ message, onRetry }) {
  return (
    <div className="rounded-2xl border border-red-100 bg-red-50 px-5 py-5 text-center">
      <p className="text-sm font-semibold text-red-600">{message}</p>

      {onRetry && (
        <Button onClick={onRetry} variant="danger" className="mt-4">
          다시 시도
        </Button>
      )}
    </div>
  );
}

function EmptyState({ text }) {
  return (
    <div className="flex min-h-[150px] flex-col items-center justify-center gap-3 rounded-2xl border border-dashed border-[#cce3d4] bg-[#f4fbf6]">
      <Icon name="empty" size={36} style={{opacity:0.5}} />
      <p className="text-sm font-semibold text-[#789184]">{text}</p>
    </div>
  );
}

function Panel({ eyebrow, title, description, right, children }) {
  return (
    <section className="rounded-[26px] border border-[#d8edd8] bg-white/95 p-6 shadow-[0_8px_32px_rgba(74,140,106,0.10)] md:p-8">
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="mb-2 text-[11px] font-bold tracking-[0.16em] text-[#70a287]">
            {eyebrow}
          </p>

          <h2 className="text-xl font-extrabold text-[#1a4a30] md:text-2xl">
            {title}
          </h2>

          {description && (
            <p className="mt-2 text-sm leading-6 text-[#658674]">
              {description}
            </p>
          )}
        </div>

        {right}
      </div>

      {children}
    </section>
  );
}

function Table({ columns, children }) {
  return (
    <div className="overflow-x-auto rounded-2xl border border-[#e0efe6]">
      <table className="min-w-full border-collapse bg-white text-left text-sm">
        <thead className="bg-[#e8f5ee] text-[#37684e]">
          <tr>
            {columns.map((column) => (
              <th
                key={column}
                className="whitespace-nowrap px-5 py-4 text-xs font-extrabold"
              >
                {column}
              </th>
            ))}
          </tr>
        </thead>

        <tbody className="text-[#284735]">{children}</tbody>
      </table>
    </div>
  );
}

function EmptyRow({ colSpan, text = "표시할 데이터가 없습니다." }) {
  return (
    <tr>
      <td
        colSpan={colSpan}
        className="px-5 py-12 text-center text-sm font-semibold text-[#789184]"
      >
        {text}
      </td>
    </tr>
  );
}

function Pagination({ skip, itemCount, onPrevious, onNext }) {
  const page = Math.floor(skip / PAGE_LIMIT) + 1;

  return (
    <div className="mt-5 flex items-center justify-between">
      <p className="text-sm font-semibold text-[#658674]">
        {page} 페이지 · 페이지당 {PAGE_LIMIT}건
      </p>

      <div className="flex gap-2">
        <Button disabled={skip === 0} onClick={onPrevious}>
          이전
        </Button>

        <Button disabled={itemCount < PAGE_LIMIT} onClick={onNext}>
          다음
        </Button>
      </div>
    </div>
  );
}

export default function AdminDashboard() {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState("summary");
  const shouldReduceMotion = useReducedMotion();

  const handleAuthError = useCallback(
    (error) => {
      const status = error.response?.status;

      if (status === 401) {
        alert("로그인이 만료되었거나 인증 정보가 없습니다.");
        navigate("/login", { replace: true });
        return true;
      }

      if (status === 403) {
        alert("관리자 권한이 없는 계정입니다.");
        navigate("/check", { replace: true });
        return true;
      }

      return false;
    },
    [navigate],
  );

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#f0f9f3]">
      <div
        className="pointer-events-none fixed -right-32 -top-32 h-[470px] w-[470px] rounded-full opacity-50"
        style={{
          background: "radial-gradient(circle, #b8e0c8 0%, transparent 70%)",
        }}
      />

      <div
        className="pointer-events-none fixed -bottom-24 -left-24 h-[360px] w-[360px] rounded-full opacity-40"
        style={{
          background: "radial-gradient(circle, #c8ebd8 0%, transparent 70%)",
        }}
      />

      <div
        className="pointer-events-none fixed inset-0"
        style={{
          backgroundImage:
            "radial-gradient(rgba(74,140,106,0.10) 1px, transparent 1px)",
          backgroundSize: "28px 28px",
        }}
      />

      <Header />

      <main className="relative z-10 mx-auto max-w-7xl px-5 py-12 md:px-8">
        <section className="mb-10 text-center">
          <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-[#a0d4b8] bg-[#c8ebd8] px-4 py-2 text-xs font-bold text-[#2d6b4a]">
            <span className="h-2 w-2 animate-pulse rounded-full bg-[#4a8c6a]" />
            관리자 전용 콘솔
          </div>

          <h1 className="text-3xl font-black leading-tight tracking-[-0.04em] text-[#1a4a30] md:text-5xl">
            SafeLink 운영을
            <br />
            <span className="text-[#4a8c6a]">안전하게 관리하세요</span>
          </h1>

          <p className="mx-auto mt-4 max-w-xl text-sm leading-7 text-[#5a8a6a] md:text-base">
            사용자, 검사 이력, 정책 등록, 신고 URL과 관리자 활동 기록을 통합
            관리합니다.
          </p>

          <div className="mt-7 flex flex-wrap justify-center gap-3">
            <Button onClick={() => navigate("/check")} variant="primary">
              <Icon name="search-white" size={16} /> URL 검사 화면
            </Button>

            <Button onClick={() => navigate("/dashboard")}>
              <Icon name="chart-teal" size={16} /> 사용자 대시보드
            </Button>
          </div>
        </section>

        <nav className="mb-6 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          {TABS.map((tab) => {
            const selected = tab.id === activeTab;

            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-2xl border px-4 py-4 text-sm font-extrabold transition-all duration-300 ${
                  selected
                    ? "border-[#4a8c6a] bg-[#4a8c6a] text-white shadow-[0_5px_18px_rgba(74,140,106,0.20)]"
                    : "border-[#d8edd8] bg-white/95 text-[#37684e] hover:bg-[#e8f5ee]"
                }`}
              >
                <span className="mr-2"><Icon name={tab.icon} size={16} /></span>
                {tab.label}
              </button>
            );
          })}
        </nav>

        <AnimatePresence mode="wait" initial={false}>
          <motion.div
            key={activeTab}
            initial={shouldReduceMotion ? false : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={shouldReduceMotion ? undefined : { opacity: 0, y: -8 }}
            transition={{
              duration: shouldReduceMotion ? 0 : 0.24,
              ease: [0.22, 1, 0.36, 1],
            }}
          >
            {activeTab === "summary" && (
              <SummarySection onAuthError={handleAuthError} />
            )}

            {activeTab === "users" && (
              <UsersSection onAuthError={handleAuthError} />
            )}

            {activeTab === "scans" && (
              <ScansSection onAuthError={handleAuthError} />
            )}

            {activeTab === "policies" && (
              <PoliciesSection onAuthError={handleAuthError} />
            )}

            {activeTab === "reports" && (
              <ReportsSection onAuthError={handleAuthError} />
            )}

            {activeTab === "logs" && (
              <LogsSection onAuthError={handleAuthError} />
            )}
          </motion.div>
        </AnimatePresence>
      </main>
    </div>
  );
}

function SummarySection({ onAuthError }) {
  const [summary, setSummary] = useState(null);
  const [pendingReportCount, setPendingReportCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState("");

  const loadSummary = useCallback(async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const [summaryResponse, pendingCount] = await Promise.all([
        api.get("/admin/dashboard/summary"),
        countPagedItems("/admin/reports", { status: "pending" }),
      ]);

      setSummary(summaryResponse.data);
      setPendingReportCount(pendingCount);
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "관리자 통계를 불러오지 못했습니다."),
      );
    } finally {
      setLoading(false);
    }
  }, [onAuthError]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  const cards = [
    {
      title: "총 검사 수",
      value: summary?.total_scans ?? 0,
      icon: "clipboard",
      valueColor: "text-[#287456]",
      iconBackground: "bg-[#daf0e2]",
    },
    {
      title: "위험 URL",
      value: summary?.phishing_scans ?? 0,
      icon: "siren",
      valueColor: "text-[#c73d3d]",
      iconBackground: "bg-[#fde4e4]",
    },
    {
      title: "보통 URL",
      value: summary?.suspicious_scans ?? 0,
      icon: "warning-error",
      valueColor: "text-[#c57800]",
      iconBackground: "bg-[#fff0d9]",
    },
    {
      title: "안전 URL",
      value: summary?.safe_scans ?? 0,
      icon: "shield",
      valueColor: "text-[#18814d]",
      iconBackground: "bg-[#daf0e2]",
    },
    {
      title: "미처리 신고",
      value: pendingReportCount,
      icon: "email",
      valueColor: "text-[#c57800]",
      iconBackground: "bg-[#fff0d9]",
    },
  ];

  const operationStats = [
    ["전체 사용자", summary?.total_users],
    ["활성 사용자", summary?.active_users],
    ["차단 사용자", summary?.blocked_users],
    ["블랙리스트 적중", summary?.blacklist_hits],
    ["화이트리스트 적중", summary?.whitelist_hits],
    ["신규 도메인 검사", summary?.new_domain_scans],
    ["위험 비율", percentText(summary?.phishing_ratio)],
    ["신규 도메인 비율", percentText(summary?.new_domain_ratio)],
    ["평균 분석 시간", timeText(summary?.avg_analysis_time_ms)],
  ];

  return (
    <Panel
      eyebrow="ADMIN SUMMARY"
      title="관리자 대시보드"
      description="서비스 전체 검사 현황과 신고 처리 현황을 확인합니다."
      right={<Button onClick={loadSummary}>새로고침</Button>}
    >
      {loading && <LoadingBox text="전체 통계를 불러오는 중입니다..." />}

      {!loading && errorMessage && (
        <ErrorBox message={errorMessage} onRetry={loadSummary} />
      )}

      {!loading && !errorMessage && summary && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
            {cards.map((card) => (
              <div
                key={card.title}
                className="rounded-2xl border border-[#e0efe6] bg-[#f4fbf6] p-5"
              >
                <div
                  className={`mb-4 flex h-11 w-11 items-center justify-center rounded-xl text-xl ${card.iconBackground}`}
                >
                  <Icon name={card.icon} size={22} />
                </div>

                <p className="text-xs font-bold text-[#698978]">{card.title}</p>

                <p
                  className={`mt-2 text-4xl font-black tracking-[-0.04em] ${card.valueColor}`}
                >
                  {numberText(card.value)}
                </p>
              </div>
            ))}
          </div>

          <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {operationStats.map(([label, value]) => (
              <div
                key={label}
                className="flex items-center justify-between rounded-xl border border-[#e0efe6] bg-white px-4 py-4"
              >
                <p className="text-sm font-bold text-[#698978]">{label}</p>
                <p className="text-base font-extrabold text-[#1a4a30]">
                  {typeof value === "string" ? value : numberText(value)}
                </p>
              </div>
            ))}
          </div>
        </>
      )}
    </Panel>
  );
}

function UsersSection({ onAuthError }) {
  const [users, setUsers] = useState([]);
  const [selectedUser, setSelectedUser] = useState(null);
  const [statusDraft, setStatusDraft] = useState({});
  const [reasonDraft, setReasonDraft] = useState({});
  const [skip, setSkip] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busyUserId, setBusyUserId] = useState(null);
  const [errorMessage, setErrorMessage] = useState("");

  const loadUsers = useCallback(async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const response = await api.get("/admin/users", {
        params: { skip, limit: PAGE_LIMIT },
      });
      const result = getArray(response.data, "users", "items");

      setUsers(result);

      const nextStatusDraft = {};

      result.forEach((user) => {
        nextStatusDraft[user.id] = getUserStatus(user);
      });

      setStatusDraft(nextStatusDraft);
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "사용자 목록을 불러오지 못했습니다."),
      );
    } finally {
      setLoading(false);
    }
  }, [onAuthError, skip]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const loadUserDetail = async (userId) => {
    try {
      setErrorMessage("");

      const response = await api.get(`/admin/users/${userId}`);
      setSelectedUser(response.data);
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "사용자 상세 정보를 불러오지 못했습니다."),
      );
    }
  };

  const applyUserStatus = async (user) => {
    const userStatus = statusDraft[user.id] ?? getUserStatus(user);
    const reason = reasonDraft[user.id]?.trim() ?? "";

    try {
      setBusyUserId(user.id);
      setErrorMessage("");

      const payload = getUserStatusPayload(userStatus, reason);

      const response = await api.patch(
        `/admin/users/${user.id}/status`,
        payload,
      );

      const updatedUser = response.data;

      setUsers((previous) =>
        previous.map((item) => (item.id === user.id ? updatedUser : item)),
      );

      if (selectedUser?.id === user.id) {
        await loadUserDetail(user.id);
      }

      alert("사용자 상태가 변경되었습니다.");
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "사용자 상태 변경에 실패했습니다."),
      );
    } finally {
      setBusyUserId(null);
    }
  };

  return (
    <Panel
      eyebrow="USER MANAGEMENT"
      title="사용자 관리"
      description="이메일 기준으로 사용자를 확인하고 활성, 비활성, 차단 상태를 변경합니다."
      right={<Button onClick={loadUsers}>새로고침</Button>}
    >
      {loading && <LoadingBox text="사용자 목록을 불러오는 중입니다..." />}

      {!loading && errorMessage && (
        <div className="mb-5">
          <ErrorBox message={errorMessage} onRetry={loadUsers} />
        </div>
      )}

      {!loading && (
        <>
          <Table
            columns={[
              "사용자명",
              "이메일",
              "권한",
              "현재 상태",
              "상태 변경",
              "사유",
              "관리",
            ]}
          >
            {users.length === 0 ? (
              <EmptyRow colSpan={7} />
            ) : (
              users.map((user) => (
                <tr key={user.id} className="border-t border-[#e7f1ea]">
                  <td className="whitespace-nowrap px-5 py-4 font-semibold">
                    {user.username || "-"}
                  </td>

                  <td className="max-w-[250px] break-all px-5 py-4 font-semibold text-[#1a4a30]">
                    {user.email || "-"}
                  </td>

                  <td className="px-5 py-4">
                    <Badge value={user.is_admin ? "admin" : "user"} />
                  </td>

                  <td className="px-5 py-4">
                    <Badge value={getUserStatus(user)} />
                  </td>

                  <td className="min-w-[145px] px-5 py-4">
                    <Select
                      value={statusDraft[user.id] ?? getUserStatus(user)}
                      onChange={(event) =>
                        setStatusDraft((previous) => ({
                          ...previous,
                          [user.id]: event.target.value,
                        }))
                      }
                    >
                      <option value="active">활성</option>
                      <option value="inactive">비활성</option>
                      <option value="blocked">차단</option>
                    </Select>
                  </td>

                  <td className="min-w-[220px] px-5 py-4">
                    <Input
                      value={reasonDraft[user.id] ?? ""}
                      onChange={(event) =>
                        setReasonDraft((previous) => ({
                          ...previous,
                          [user.id]: event.target.value,
                        }))
                      }
                      placeholder="상태 변경 사유"
                    />
                  </td>

                  <td className="px-5 py-4">
                    <div className="flex gap-2">
                      <Button onClick={() => loadUserDetail(user.id)}>
                        상세
                      </Button>

                      <Button
                        variant="primary"
                        disabled={busyUserId === user.id}
                        onClick={() => applyUserStatus(user)}
                      >
                        {busyUserId === user.id ? "처리 중" : "적용"}
                      </Button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </Table>

          <Pagination
            skip={skip}
            itemCount={users.length}
            onPrevious={() =>
              setSkip((previous) => Math.max(0, previous - PAGE_LIMIT))
            }
            onNext={() => setSkip((previous) => previous + PAGE_LIMIT)}
          />
        </>
      )}

      {selectedUser && (
        <div className="mt-6 rounded-2xl border border-[#e0efe6] bg-[#f4fbf6] p-5">
          <div className="mb-5 flex items-center justify-between gap-3">
            <h3 className="text-base font-extrabold text-[#1a4a30]">
              사용자 상세 정보
            </h3>

            <Button onClick={() => setSelectedUser(null)}>닫기</Button>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["이메일", selectedUser.email],
              ["사용자명", selectedUser.username],
              ["관리자 여부", selectedUser.is_admin ? "관리자" : "일반 사용자"],
              ["활성 여부", selectedUser.is_active ? "활성" : "비활성"],
              ["차단 여부", selectedUser.is_blocked ? "차단됨" : "차단 아님"],
              ["총 검사 수", numberText(selectedUser.total_scans)],
              ["위험 URL", numberText(selectedUser.phishing_scans)],
              ["안전 URL", numberText(selectedUser.safe_scans)],
              ["가입일", formatDate(selectedUser.created_at)],
            ].map(([label, value]) => (
              <div
                key={label}
                className="rounded-xl border border-[#e0efe6] bg-white px-4 py-4"
              >
                <p className="text-xs font-bold text-[#789184]">{label}</p>
                <p className="mt-2 break-all text-sm font-semibold text-[#1a4a30]">
                  {value ?? "-"}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
    </Panel>
  );
}

function ScansSection({ onAuthError }) {
  const [scans, setScans] = useState([]);
  const [userEmailMap, setUserEmailMap] = useState({});
  const [filters, setFilters] = useState({
    userEmail: "",
    predictionLabel: "",
    startDate: "",
    endDate: "",
  });
  const [appliedFilters, setAppliedFilters] = useState({
    userEmail: "",
    predictionLabel: "",
    startDate: "",
    endDate: "",
  });
  const [skip, setSkip] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState("");

  const loadScans = useCallback(async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const params = {
        skip,
        limit: PAGE_LIMIT,
      };

      if (appliedFilters.userEmail.trim()) {
        params.user_email = appliedFilters.userEmail.trim();
      }

      if (appliedFilters.predictionLabel) {
        params.prediction_label = appliedFilters.predictionLabel;
      }

      if (appliedFilters.startDate) {
        params.start_date = appliedFilters.startDate;
      }

      if (appliedFilters.endDate) {
        params.end_date = appliedFilters.endDate;
      }

      const scanResponse = await api.get("/admin/scans", { params });
      const scanList = getArray(scanResponse.data, "scans", "items");

      const nextUserEmailMap = await getUserEmailMap(
        scanList.map((scan) => scan.user_id),
      );

      setUserEmailMap(nextUserEmailMap);
      setScans(scanList);
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "검사 이력을 불러오지 못했습니다."),
      );
    } finally {
      setLoading(false);
    }
  }, [appliedFilters, onAuthError, skip]);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  const applyFilters = () => {
    setSkip(0);
    setAppliedFilters(filters);
  };

  const resetFilters = () => {
    const emptyFilters = {
      userEmail: "",
      predictionLabel: "",
      startDate: "",
      endDate: "",
    };

    setFilters(emptyFilters);
    setSkip(0);
    setAppliedFilters(emptyFilters);
  };

  return (
    <Panel
      eyebrow="SCAN HISTORY"
      title="URL 검사 관리"
      description="전체 검사 이력을 사용자 이메일, 판정 결과, 날짜 기준으로 조회합니다."
      right={<Button onClick={loadScans}>새로고침</Button>}
    >
      <div className="mb-6 grid gap-3 rounded-2xl border border-[#e0efe6] bg-[#f4fbf6] p-4 md:grid-cols-2 xl:grid-cols-[1.25fr_1fr_1fr_1fr_auto_auto]">
        <Input
          value={filters.userEmail}
          onChange={(event) =>
            setFilters((previous) => ({
              ...previous,
              userEmail: event.target.value,
            }))
          }
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              applyFilters();
            }
          }}
          placeholder="사용자 이메일 검색"
        />

        <Select
          value={filters.predictionLabel}
          onChange={(event) =>
            setFilters((previous) => ({
              ...previous,
              predictionLabel: event.target.value,
            }))
          }
        >
          <option value="">전체 판정</option>
          <option value="safe">안전</option>
          <option value="suspicious">보통</option>
          <option value="phishing">위험</option>
        </Select>

        <Input
          type="date"
          value={filters.startDate}
          onChange={(event) =>
            setFilters((previous) => ({
              ...previous,
              startDate: event.target.value,
            }))
          }
        />

        <Input
          type="date"
          value={filters.endDate}
          onChange={(event) =>
            setFilters((previous) => ({
              ...previous,
              endDate: event.target.value,
            }))
          }
        />

        <Button onClick={applyFilters} variant="primary">
          조회
        </Button>

        <Button onClick={resetFilters}>초기화</Button>
      </div>

      {loading && <LoadingBox text="검사 이력을 불러오는 중입니다..." />}

      {!loading && errorMessage && (
        <ErrorBox message={errorMessage} onRetry={loadScans} />
      )}

      {!loading && !errorMessage && (
        <>
          <Table
            columns={[
              "사용자 이메일",
              "입력 URL",
              "정규화 URL",
              "판정",
              "위험 점수",
              "검사일",
            ]}
          >
            {scans.length === 0 ? (
              <EmptyRow colSpan={6} />
            ) : (
              scans.map((scan) => (
                <tr key={scan.id} className="border-t border-[#e7f1ea]">
                  <td className="max-w-[230px] break-all px-5 py-4 font-semibold text-[#1a4a30]">
                    {scan.user_id == null
                      ? "비로그인 사용자"
                      : userEmailMap[scan.user_id] || "이메일 조회 실패"}
                  </td>

                  <td className="max-w-[270px] break-all px-5 py-4 font-semibold">
                    {scan.url || scan.original_url || "-"}
                  </td>

                  <td className="max-w-[270px] break-all px-5 py-4 text-xs text-[#527361]">
                    {scan.normalized_url || "-"}
                  </td>

                  <td className="px-5 py-4">
                    <Badge value={scan.prediction_label} />
                  </td>

                  <td className="whitespace-nowrap px-5 py-4">
                    {scan.risk_score ?? "-"}
                  </td>

                  <td className="whitespace-nowrap px-5 py-4">
                    {formatDate(scan.created_at)}
                  </td>
                </tr>
              ))
            )}
          </Table>

          <Pagination
            skip={skip}
            itemCount={scans.length}
            onPrevious={() =>
              setSkip((previous) => Math.max(0, previous - PAGE_LIMIT))
            }
            onNext={() => setSkip((previous) => previous + PAGE_LIMIT)}
          />
        </>
      )}
    </Panel>
  );
}

function PoliciesSection({ onAuthError }) {
  const [policies, setPolicies] = useState([]);
  const [search, setSearch] = useState({
    policyType: "blacklist",
    keyword: "",
  });
  const [form, setForm] = useState({
    pattern: "",
    policy_type: "blacklist",
    match_type: "domain",
    description: "",
    is_active: true,
  });
  const [editingId, setEditingId] = useState(null);
  const [searched, setSearched] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");

  const searchPolicies = async () => {
    const keyword = search.keyword.trim();

    if (keyword.length < 2) {
      alert(
        "정책 데이터가 매우 많아 전체 조회는 지원하지 않습니다.\nURL 또는 도메인 검색어를 2글자 이상 입력해주세요.",
      );
      return;
    }

    try {
      setLoading(true);
      setSearched(true);
      setErrorMessage("");

      const response = await api.get("/admin/policies", {
        params: {
          policy_type: search.policyType,
          keyword,
          sort_by: "created_at",
          order: "desc",
        },
      });

      const result = getArray(response.data, "policies", "items");

      setPolicies(result.slice(0, POLICY_RENDER_LIMIT));
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "정책 목록을 조회하지 못했습니다."),
      );
    } finally {
      setLoading(false);
    }
  };

  const resetForm = () => {
    setEditingId(null);
    setForm({
      pattern: "",
      policy_type: "blacklist",
      match_type: "domain",
      description: "",
      is_active: true,
    });
  };

  const savePolicy = async (event) => {
    event.preventDefault();

    if (!form.pattern.trim()) {
      alert("등록할 URL 또는 도메인을 입력해주세요.");
      return;
    }

    const payload = {
      pattern: form.pattern.trim(),
      policy_type: form.policy_type,
      match_type: form.match_type,
      description: form.description.trim() || null,
      ...(editingId ? { is_active: form.is_active } : {}),
    };

    try {
      setSaving(true);
      setErrorMessage("");

      if (editingId) {
        const response = await api.patch(
          `/admin/policies/${editingId}`,
          payload,
        );

        setPolicies((previous) =>
          previous.map((policy) =>
            policy.id === editingId ? response.data : policy,
          ),
        );

        alert("정책이 수정되었습니다.");
      } else {
        const response = await api.post("/admin/policies", payload);

        if (searched) {
          setPolicies((previous) =>
            [response.data, ...previous].slice(0, POLICY_RENDER_LIMIT),
          );
        }

        alert("정책이 등록되었습니다.");
      }

      resetForm();
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(getErrorMessage(error, "정책 저장에 실패했습니다."));
    } finally {
      setSaving(false);
    }
  };

  const startEdit = (policy) => {
    setEditingId(policy.id);
    setForm({
      pattern: policy.pattern || "",
      policy_type: policy.policy_type || "blacklist",
      match_type: policy.match_type || "domain",
      description: policy.description || "",
      is_active: policy.is_active ?? true,
    });
  };

  const deletePolicy = async (policyId) => {
    if (!window.confirm("해당 정책을 삭제하시겠습니까?")) {
      return;
    }

    try {
      setErrorMessage("");

      await api.delete(`/admin/policies/${policyId}`);

      setPolicies((previous) =>
        previous.filter((policy) => policy.id !== policyId),
      );

      if (editingId === policyId) {
        resetForm();
      }

      alert("정책이 삭제되었습니다.");
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(getErrorMessage(error, "정책 삭제에 실패했습니다."));
    }
  };

  return (
    <Panel
      eyebrow="POLICY MANAGEMENT"
      title="정책 관리"
      description="화이트리스트·블랙리스트 정책은 등록 즉시 URL 검사에 반영됩니다."
    >
      <form
        onSubmit={savePolicy}
        className="mb-6 rounded-2xl border border-[#e0efe6] bg-[#f4fbf6] p-5"
      >
        <p className="mb-4 text-sm font-extrabold text-[#1a4a30]">
          {editingId ? "정책 수정" : "새 정책 등록"}
        </p>

        <div className="grid gap-3 lg:grid-cols-[1.15fr_0.7fr_0.7fr_1fr_auto_auto]">
          <Input
            value={form.pattern}
            onChange={(event) =>
              setForm((previous) => ({
                ...previous,
                pattern: event.target.value,
              }))
            }
            placeholder="URL 또는 도메인"
          />

          <Select
            value={form.policy_type}
            onChange={(event) =>
              setForm((previous) => ({
                ...previous,
                policy_type: event.target.value,
              }))
            }
          >
            <option value="blacklist">블랙리스트</option>
            <option value="whitelist">화이트리스트</option>
          </Select>

          <Select
            value={form.match_type}
            onChange={(event) =>
              setForm((previous) => ({
                ...previous,
                match_type: event.target.value,
              }))
            }
          >
            <option value="domain">도메인</option>
            <option value="exact">정확 일치</option>
            <option value="substring">부분 일치</option>
          </Select>

          <Input
            value={form.description}
            onChange={(event) =>
              setForm((previous) => ({
                ...previous,
                description: event.target.value,
              }))
            }
            placeholder="등록 설명"
          />

          <Button type="submit" variant="primary" disabled={saving}>
            {saving ? "저장 중" : editingId ? "수정" : "등록"}
          </Button>

          {editingId && <Button onClick={resetForm}>취소</Button>}
        </div>

        {editingId && (
          <label className="mt-4 inline-flex items-center gap-2 text-sm font-bold text-[#37684e]">
            <input
              type="checkbox"
              checked={form.is_active}
              onChange={(event) =>
                setForm((previous) => ({
                  ...previous,
                  is_active: event.target.checked,
                }))
              }
            />
            활성 정책으로 사용
          </label>
        )}
      </form>

      <div className="mb-6 rounded-2xl border border-[#e0efe6] bg-[#f4fbf6] p-5">
        <div className="mb-3 flex items-center gap-2">
          <Icon name="search-zoom" size={18} />
          <p className="text-sm font-extrabold text-[#1a4a30]">
            등록 정책 검색
          </p>
        </div>

        <p className="mb-4 text-xs leading-6 text-[#658674]">
          전체 정책은 수십만 건이므로 자동으로 불러오지 않습니다. 도메인 또는
          URL 검색어를 입력한 뒤 조회해주세요.
        </p>

        <div className="grid gap-3 md:grid-cols-[0.7fr_1.4fr_auto]">
          <Select
            value={search.policyType}
            onChange={(event) =>
              setSearch((previous) => ({
                ...previous,
                policyType: event.target.value,
              }))
            }
          >
            <option value="blacklist">블랙리스트</option>
            <option value="whitelist">화이트리스트</option>
          </Select>

          <Input
            value={search.keyword}
            onChange={(event) =>
              setSearch((previous) => ({
                ...previous,
                keyword: event.target.value,
              }))
            }
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                searchPolicies();
              }
            }}
            placeholder="검색할 URL 또는 도메인 입력"
          />

          <Button onClick={searchPolicies} variant="primary">
            검색
          </Button>
        </div>
      </div>

      {errorMessage && (
        <div className="mb-5">
          <ErrorBox message={errorMessage} onRetry={searchPolicies} />
        </div>
      )}

      {loading && <LoadingBox text="정책 검색 결과를 불러오는 중입니다..." />}

      {!loading && !searched && (
        <EmptyState text="검색어를 입력하면 등록된 정책을 확인할 수 있습니다." />
      )}

      {!loading && searched && (
        <>
          <p className="mb-3 text-xs font-semibold text-[#789184]">
            화면에는 최대 {POLICY_RENDER_LIMIT}건까지 표시됩니다.
          </p>

          <Table
            columns={[
              "URL / 도메인",
              "정책 유형",
              "매칭 방식",
              "상태",
              "설명",
              "등록일",
              "관리",
            ]}
          >
            {policies.length === 0 ? (
              <EmptyRow colSpan={7} text="검색된 정책이 없습니다." />
            ) : (
              policies.map((policy) => (
                <tr key={policy.id} className="border-t border-[#e7f1ea]">
                  <td className="max-w-[300px] break-all px-5 py-4 font-semibold">
                    {policy.pattern || "-"}
                  </td>

                  <td className="px-5 py-4">
                    <Badge value={policy.policy_type} />
                  </td>

                  <td className="px-5 py-4">
                    <Badge value={policy.match_type} />
                  </td>

                  <td className="px-5 py-4">
                    <Badge
                      value={policy.is_active === false ? "inactive" : "active"}
                    />
                  </td>

                  <td className="max-w-[260px] break-words px-5 py-4">
                    {policy.description || "-"}
                  </td>

                  <td className="whitespace-nowrap px-5 py-4">
                    {formatDate(policy.created_at)}
                  </td>

                  <td className="px-5 py-4">
                    <div className="flex gap-2">
                      <Button onClick={() => startEdit(policy)}>수정</Button>

                      <Button
                        variant="danger"
                        onClick={() => deletePolicy(policy.id)}
                      >
                        삭제
                      </Button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </Table>
        </>
      )}
    </Panel>
  );
}

function ReportsSection({ onAuthError }) {
  const [reports, setReports] = useState([]);
  const [statusFilter, setStatusFilter] = useState("pending");
  const [drafts, setDrafts] = useState({});
  const [skip, setSkip] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busyReportId, setBusyReportId] = useState(null);
  const [errorMessage, setErrorMessage] = useState("");

  const loadReports = useCallback(async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const response = await api.get("/admin/reports", {
        params: {
          skip,
          limit: PAGE_LIMIT,
          ...(statusFilter ? { status: statusFilter } : {}),
        },
      });

      const result = getArray(response.data, "reports", "items");
      setReports(result);

      const nextDrafts = {};
      result.forEach((report) => {
        nextDrafts[report.id] = {
          status: report.status || "pending",
          policy_action: "",
        };
      });
      setDrafts(nextDrafts);
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "신고 URL 목록을 불러오지 못했습니다."),
      );
    } finally {
      setLoading(false);
    }
  }, [onAuthError, skip, statusFilter]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const changeFilter = (value) => {
    setSkip(0);
    setStatusFilter(value);
  };

  const updateDraft = (reportId, key, value) => {
    setDrafts((previous) => ({
      ...previous,
      [reportId]: {
        ...previous[reportId],
        [key]: value,
      },
    }));
  };

  const applyReportStatus = async (report) => {
    const draft = drafts[report.id] || {
      status: report.status || "pending",
      policy_action: "",
    };

    const payload = {
      status: draft.status,
      policy_action:
        draft.status === "accepted" && draft.policy_action
          ? draft.policy_action
          : null,
    };

    try {
      setBusyReportId(report.id);
      setErrorMessage("");

      await api.patch(`/admin/reports/${report.id}/status`, payload);

      alert(
        payload.status === "accepted" && payload.policy_action
          ? "신고가 승인되었고 정책이 함께 등록되었습니다."
          : "신고 처리 상태가 변경되었습니다.",
      );

      await loadReports();
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(getErrorMessage(error, "신고 상태 변경에 실패했습니다."));
    } finally {
      setBusyReportId(null);
    }
  };

  return (
    <Panel
      eyebrow="REPORTED URL"
      title="신고 URL 관리"
      description="신고를 승인하거나 반려하고, 승인 시 화이트리스트·블랙리스트 정책으로 등록할 수 있습니다."
      right={
        <Select
          className="min-w-[160px]"
          value={statusFilter}
          onChange={(event) => changeFilter(event.target.value)}
        >
          <option value="pending">미처리 신고</option>
          <option value="">전체 신고</option>
          <option value="reviewed">검토 완료</option>
          <option value="accepted">승인</option>
          <option value="rejected">반려</option>
        </Select>
      }
    >
      {loading && <LoadingBox text="신고 목록을 불러오는 중입니다..." />}

      {!loading && errorMessage && (
        <ErrorBox message={errorMessage} onRetry={loadReports} />
      )}

      {!loading && !errorMessage && (
        <>
          <Table
            columns={[
              "신고 URL",
              "상태",
              "신고 사유",
              "신고일",
              "처리 상태",
              "정책 등록",
              "관리",
            ]}
          >
            {reports.length === 0 ? (
              <EmptyRow colSpan={7} />
            ) : (
              reports.map((report) => {
                const draft = drafts[report.id] || {
                  status: report.status || "pending",
                  policy_action: "",
                };

                return (
                  <tr key={report.id} className="border-t border-[#e7f1ea]">
                    <td className="max-w-[290px] break-all px-5 py-4 font-semibold">
                      {report.normalized_url ||
                        report.url ||
                        report.original_url ||
                        report.pattern ||
                        "-"}
                    </td>

                    <td className="px-5 py-4">
                      <Badge value={report.status} />
                    </td>

                    <td className="max-w-[240px] break-words px-5 py-4">
                      {report.reason || report.description || "-"}
                    </td>

                    <td className="whitespace-nowrap px-5 py-4">
                      {formatDate(report.created_at)}
                    </td>

                    <td className="min-w-[135px] px-5 py-4">
                      <Select
                        value={draft.status}
                        onChange={(event) =>
                          updateDraft(report.id, "status", event.target.value)
                        }
                      >
                        <option value="pending">미처리</option>
                        <option value="reviewed">검토 완료</option>
                        <option value="accepted">승인</option>
                        <option value="rejected">반려</option>
                      </Select>
                    </td>

                    <td className="min-w-[150px] px-5 py-4">
                      <Select
                        value={draft.policy_action}
                        disabled={draft.status !== "accepted"}
                        onChange={(event) =>
                          updateDraft(
                            report.id,
                            "policy_action",
                            event.target.value,
                          )
                        }
                      >
                        <option value="">등록 안 함</option>
                        <option value="blacklist">블랙리스트</option>
                        <option value="whitelist">화이트리스트</option>
                      </Select>
                    </td>

                    <td className="px-5 py-4">
                      <Button
                        variant="primary"
                        disabled={busyReportId === report.id}
                        onClick={() => applyReportStatus(report)}
                      >
                        {busyReportId === report.id ? "처리 중" : "적용"}
                      </Button>
                    </td>
                  </tr>
                );
              })
            )}
          </Table>

          <Pagination
            skip={skip}
            itemCount={reports.length}
            onPrevious={() =>
              setSkip((previous) => Math.max(0, previous - PAGE_LIMIT))
            }
            onNext={() => setSkip((previous) => previous + PAGE_LIMIT)}
          />
        </>
      )}
    </Panel>
  );
}

function LogsSection({ onAuthError }) {
  const [logs, setLogs] = useState([]);
  const [adminEmailMap, setAdminEmailMap] = useState({});
  const [skip, setSkip] = useState(0);
  const [action, setAction] = useState("");
  const [appliedAction, setAppliedAction] = useState("");
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState("");

  const loadLogs = useCallback(async () => {
    try {
      setLoading(true);
      setErrorMessage("");

      const response = await api.get("/admin/logs", {
        params: {
          skip,
          limit: PAGE_LIMIT,
          ...(appliedAction ? { action: appliedAction } : {}),
        },
      });

      const logList = getArray(response.data, "logs", "items");
      const nextAdminEmailMap = await getUserEmailMap(
        logList.map((log) => log.admin_user_id ?? log.admin_id),
      );

      setAdminEmailMap(nextAdminEmailMap);
      setLogs(logList);
    } catch (error) {
      if (onAuthError(error)) {
        return;
      }

      setErrorMessage(
        getErrorMessage(error, "관리자 로그를 불러오지 못했습니다."),
      );
    } finally {
      setLoading(false);
    }
  }, [appliedAction, onAuthError, skip]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const searchLogs = () => {
    setSkip(0);
    setAppliedAction(action.trim());
  };

  const resetLogs = () => {
    setSkip(0);
    setAction("");
    setAppliedAction("");
  };

  return (
    <Panel
      eyebrow="ADMIN LOG"
      title="관리자 활동 로그"
      description="사용자 상태 변경과 정책 처리 등 관리자 활동 기록을 확인합니다."
      right={<Button onClick={loadLogs}>새로고침</Button>}
    >
      <div className="mb-6 grid gap-3 rounded-2xl border border-[#e0efe6] bg-[#f4fbf6] p-4 md:grid-cols-[1fr_auto_auto]">
        <Input
          value={action}
          onChange={(event) => setAction(event.target.value)}
          placeholder="행동 유형 검색 예: POLICY_CREATE, USER_STATUS_UPDATE"
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              searchLogs();
            }
          }}
        />

        <Button variant="primary" onClick={searchLogs}>
          검색
        </Button>

        <Button onClick={resetLogs}>초기화</Button>
      </div>

      {loading && <LoadingBox text="관리자 로그를 불러오는 중입니다..." />}

      {!loading && errorMessage && (
        <ErrorBox message={errorMessage} onRetry={loadLogs} />
      )}

      {!loading && !errorMessage && (
        <>
          <Table
            columns={[
              "관리자 이메일",
              "행동",
              "대상 유형",
              "대상 값",
              "상세",
              "처리일",
            ]}
          >
            {logs.length === 0 ? (
              <EmptyRow colSpan={6} />
            ) : (
              logs.map((log, index) => {
                const adminId = log.admin_user_id ?? log.admin_id;

                return (
                  <tr key={log.id ?? index} className="border-t border-[#e7f1ea]">
                    <td className="max-w-[240px] break-all px-5 py-4 font-semibold text-[#1a4a30]">
                      {adminEmailMap[adminId] || "이메일 정보 없음"}
                    </td>

                    <td className="whitespace-nowrap px-5 py-4 font-semibold">
                      {log.action ?? "-"}
                    </td>

                    <td className="px-5 py-4">{log.target_type ?? "-"}</td>

                    <td className="max-w-[230px] break-all px-5 py-4">
                      {log.target_value ?? "-"}
                    </td>

                    <td className="max-w-[280px] break-words px-5 py-4">
                      {log.detail ?? "-"}
                    </td>

                    <td className="whitespace-nowrap px-5 py-4">
                      {formatDate(log.created_at)}
                    </td>
                  </tr>
                );
              })
            )}
          </Table>

          <Pagination
            skip={skip}
            itemCount={logs.length}
            onPrevious={() =>
              setSkip((previous) => Math.max(0, previous - PAGE_LIMIT))
            }
            onNext={() => setSkip((previous) => previous + PAGE_LIMIT)}
          />
        </>
      )}
    </Panel>
  );
}
