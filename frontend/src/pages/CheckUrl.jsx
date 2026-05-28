import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import Header from "../components/Header";
import api from "../api/axios";
import Icon from '../components/Icon'

export default function CheckUrl() {
  const navigate = useNavigate();
  const inputRefs = useRef([]);

  const [urls, setUrls] = useState([""]);
  const [errors, setErrors] = useState([""]);
  const [bulkResults, setBulkResults] = useState([]);

  const [isLoading, setIsLoading] = useState(false);
  const [inputFocused, setInputFocused] = useState(null);
  const [pasteFlash, setPasteFlash] = useState(null);

  const [recentHistory, setRecentHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [historyCurrentPage, setHistoryCurrentPage] = useState(1);

  const [historySortOption, setHistorySortOption] = useState(() => {
    return sessionStorage.getItem("checkUrlHistorySortOption") || "latest";
  });

  const [sortDropdownOpen, setSortDropdownOpen] = useState(false);

  const isLoggedIn =
    localStorage.getItem("isLoggedIn") === "true" &&
    Boolean(localStorage.getItem("access_token"));

  const historyItemsPerPage = 5;

  const fetchHistory = async ({ quiet = false } = {}) => {
    if (!isLoggedIn) {
      setRecentHistory([]);
      setHistoryLoading(false);
      setHistoryError("");
      return;
    }

    if (!quiet) {
      setHistoryLoading(true);
    }

    setHistoryError("");

    try {
      const res = await api.get("/history");
      const historyData = Array.isArray(res.data) ? res.data : [];

      setRecentHistory(historyData.slice(0, 100));
    } catch (err) {
      const status = err.response?.status;

      setRecentHistory([]);

      if (status === 401) {
        navigate("/login", { replace: true });
        return;
      }

      setHistoryError("최근 검사 기록을 불러오지 못했습니다.");
    } finally {
      if (!quiet) {
        setHistoryLoading(false);
      }
    }
  };

  useEffect(() => {
    if (isLoggedIn) {
      fetchHistory();
    } else {
      setHistoryLoading(false);
      setRecentHistory([]);
    }

    inputRefs.current[0]?.focus();
  }, [isLoggedIn]);

  useEffect(() => {
    const totalPages = Math.ceil(recentHistory.length / historyItemsPerPage);

    if (totalPages === 0) {
      setHistoryCurrentPage(1);
      return;
    }

    if (historyCurrentPage > totalPages) {
      setHistoryCurrentPage(totalPages);
    }
  }, [recentHistory, historyCurrentPage]);

  const addUrl = () => {
    setUrls((prev) => [...prev, ""]);
    setErrors((prev) => [...prev, ""]);
  };

  const removeUrl = (index) => {
    if (urls.length === 1) {
      return;
    }

    setUrls((prev) => prev.filter((_, i) => i !== index));
    setErrors((prev) => prev.filter((_, i) => i !== index));
    setBulkResults([]);
  };

  const changeUrl = (index, value) => {
    setUrls((prev) => prev.map((url, i) => (i === index ? value : url)));
    setErrors((prev) => prev.map((error, i) => (i === index ? "" : error)));
  };

  const setErrorAt = (index, message) => {
    setErrors((prev) =>
      prev.map((error, i) => (i === index ? message : error))
    );
  };

  const handlePaste = async (index) => {
    try {
      const text = await navigator.clipboard.readText();

      changeUrl(index, text.trim());
      setPasteFlash(index);

      setTimeout(() => {
        setPasteFlash(null);
      }, 600);

      inputRefs.current[index]?.focus();
    } catch {
      setErrorAt(
        index,
        "클립보드 접근 권한이 없습니다. Ctrl+V를 사용해주세요."
      );
    }
  };

  const handleSubmit = async () => {
    const activeUrls = urls
      .map((url, index) => ({
        index,
        url: url.trim(),
      }))
      .filter((item) => item.url.length > 0);

    if (activeUrls.length === 0 || isLoading) {
      return;
    }

    setIsLoading(true);
    setBulkResults([]);
    setErrors(urls.map(() => ""));

    if (activeUrls.length === 1) {
      const target = activeUrls[0];

      try {
        const res = await api.post("/scan/url", {
          url: target.url,
        });

        /*
          검사 결과 이동은 history 조회와 분리합니다.
          결과 페이지에서 뒤로 돌아오면 최신 history가 다시 로드됩니다.
        */
        navigate(`/result/${res.data.id}`, {
          state: {
            result: res.data,
          },
        });
      } catch (err) {
        const status = err.response?.status;

        if (status === 401) {
          if (isLoggedIn) {
            navigate("/login", { replace: true });
          } else {
            setErrorAt(
              target.index,
              "비로그인 검사가 서버에서 허용되지 않았습니다. URL 검사 API의 로그인 제한을 해제해야 합니다."
            );
          }
          return;
        }

        if (status === 400 || status === 422) {
          setErrorAt(target.index, "잘못된 URL 형식입니다.");
          return;
        }

        setErrorAt(target.index, "URL 검사 중 서버 오류가 발생했습니다.");
      } finally {
        setIsLoading(false);
      }

      return;
    }

    const results = [];

    for (const target of activeUrls) {
      try {
        const res = await api.post("/scan/url", {
          url: target.url,
        });

        results.push({
          originalIndex: target.index,
          inputUrl: target.url,
          data: res.data,
          error: null,
        });
      } catch (err) {
        const status = err.response?.status;

        if (status === 401) {
          if (isLoggedIn) {
            setIsLoading(false);
            navigate("/login", { replace: true });
            return;
          }

          results.push({
            originalIndex: target.index,
            inputUrl: target.url,
            data: null,
            error: "비로그인 검사가 서버에서 허용되지 않음",
          });
          continue;
        }

        results.push({
          originalIndex: target.index,
          inputUrl: target.url,
          data: null,
          error:
            status === 400 || status === 422
              ? "잘못된 URL 형식"
              : "검사 서버 오류",
        });
      }
    }

    setBulkResults(results);
    await fetchHistory({ quiet: true });
    setIsLoading(false);
  };

  const handleKeyDown = (e) => {
    if (e.key === "Enter") {
      handleSubmit();
    }
  };

  const getLabelStyle = (label) => {
    switch (label) {
      case "phishing":
        return {
          text: "위험",
          color: "#E8341C",
          background: "#FFF1EF",
        };

      case "suspicious":
        return {
          text: "주의",
          color: "#E07B18",
          background: "#FFF5EA",
        };

      case "safe":
        return {
          text: "안전",
          color: "#1A9E5C",
          background: "#EDF9F2",
        };

      default:
        return {
          text: "확인 필요",
          color: "#777",
          background: "#F3F3F3",
        };
    }
  };

  const getSortedHistory = () => {
    const sorted = [...recentHistory];

    switch (historySortOption) {
      case "latest":
        sorted.sort(
          (a, b) =>
            new Date(b.created_at || b.id) - new Date(a.created_at || a.id)
        );
        break;

      case "oldest":
        sorted.sort(
          (a, b) =>
            new Date(a.created_at || a.id) - new Date(b.created_at || b.id)
        );
        break;

      case "risk": {
        const riskOrder = {
          phishing: 2,
          suspicious: 1,
          safe: 0,
        };

        sorted.sort(
          (a, b) =>
            (riskOrder[b.prediction_label] ?? -1) -
            (riskOrder[a.prediction_label] ?? -1)
        );
        break;
      }

      case "riskReverse": {
        const riskOrder = {
          phishing: 2,
          suspicious: 1,
          safe: 0,
        };

        sorted.sort(
          (a, b) =>
            (riskOrder[a.prediction_label] ?? -1) -
            (riskOrder[b.prediction_label] ?? -1)
        );
        break;
      }

      default:
        break;
    }

    return sorted;
  };

  const sortedRecentHistory = getSortedHistory();
  const historyTotalPages = Math.ceil(
    sortedRecentHistory.length / historyItemsPerPage
  );
  const historyStartIndex = (historyCurrentPage - 1) * historyItemsPerPage;
  const historyEndIndex = historyStartIndex + historyItemsPerPage;
  const currentHistoryItems = sortedRecentHistory.slice(
    historyStartIndex,
    historyEndIndex
  );

  const handleHistoryPageChange = (page) => {
    if (page >= 1 && page <= historyTotalPages) {
      setHistoryCurrentPage(page);
    }
  };

  const handleHistorySortChange = (option) => {
    setHistorySortOption(option);
    sessionStorage.setItem("checkUrlHistorySortOption", option);
    setSortDropdownOpen(false);
    setHistoryCurrentPage(1);
  };

  const generateHistoryPageNumbers = () => {
    const pages = [];
    const maxVisible = 5;

    if (historyTotalPages <= maxVisible) {
      for (let i = 1; i <= historyTotalPages; i += 1) {
        pages.push(i);
      }

      return pages;
    }

    pages.push(1);

    if (historyCurrentPage > 3) {
      pages.push("...");
    }

    for (
      let i = Math.max(2, historyCurrentPage - 1);
      i <= Math.min(historyTotalPages - 1, historyCurrentPage + 1);
      i += 1
    ) {
      if (!pages.includes(i)) {
        pages.push(i);
      }
    }

    if (historyCurrentPage < historyTotalPages - 2) {
      pages.push("...");
    }

    pages.push(historyTotalPages);

    return pages;
  };

  const isValidForm = urls.some((url) => url.trim().length > 0);

  return (
    <div style={styles.root}>
      <div style={styles.bgCircle1} />
      <div style={styles.bgCircle2} />
      <div style={styles.bgDots} />

      <Header />

      <main style={styles.main}>
        <div style={styles.header}>
          <div style={styles.badge}>
            <span style={styles.badgeDot} />
            실시간 피싱 탐지
          </div>

          <h1 style={styles.title}>
            URL을 입력하고
            <br />
            <span style={styles.titleAccent}>안전 여부를 확인하세요</span>
          </h1>

          <p style={styles.subtitle}>
            의심스러운 링크를 붙여넣기 하면 AI가 즉시 분석해드립니다
          </p>
        </div>

        <div style={styles.card}>
          <div style={styles.urlList}>
            {urls.map((url, index) => (
              <div key={index} style={styles.urlItem}>
                <div
                  style={{
                    ...styles.inputWrapper,
                    ...(inputFocused === index
                      ? styles.inputWrapperFocused
                      : {}),
                    ...(pasteFlash === index
                      ? styles.inputWrapperFlash
                      : {}),
                    ...(errors[index] ? styles.inputWrapperError : {}),
                  }}
                >
                  {urls.length > 1 && (
                    <span style={styles.urlNumber}>{index + 1}</span>
                  )}

                  <Icon name="link-green" size={18} />

                  <input
                    ref={(element) => {
                      inputRefs.current[index] = element;
                    }}
                    type="text"
                    value={url}
                    onChange={(e) => changeUrl(index, e.target.value)}
                    onFocus={() => setInputFocused(index)}
                    onBlur={() => setInputFocused(null)}
                    onKeyDown={handleKeyDown}
                    placeholder="https://example.com"
                    style={styles.input}
                    disabled={isLoading}
                    spellCheck={false}
                    autoComplete="off"
                  />

                  {url && (
                    <button
                      type="button"
                      onClick={() => changeUrl(index, "")}
                      style={styles.clearBtn}
                      aria-label="입력 지우기"
                    >
                      <Icon name="close" size={16} />
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => handlePaste(index)}
                    style={styles.pasteBtn}
                  >
                    붙여넣기
                  </button>

                  {urls.length > 1 && (
                    <button
                      type="button"
                      onClick={() => removeUrl(index)}
                      style={styles.removeBtn}
                    >
                      삭제
                    </button>
                  )}
                </div>

                {errors[index] && (
                  <div style={styles.errorBox}>
                    <Icon name="warning-caution" size={16} />
                    <span>{errors[index]}</span>
                  </div>
                )}
              </div>
            ))}
          </div>

          <button
            type="button"
            onClick={addUrl}
            disabled={isLoading}
            style={{
              ...styles.addBtn,
              ...(isLoading ? styles.buttonDisabled : {}),
            }}
          >
            + URL 추가
          </button>

          <button
            type="button"
            onClick={handleSubmit}
            disabled={!isValidForm || isLoading}
            style={{
              ...styles.submitBtn,
              ...(!isValidForm || isLoading ? styles.submitBtnDisabled : {}),
            }}
          >
            {isLoading ? (
              <span style={styles.loadingRow}>
                <span style={styles.spinner} />
                분석 중...
              </span>
            ) : (
              <>
                <Icon name="search-white" size={17} />
                {urls.filter((url) => url.trim()).length > 1
                  ? `URL ${
                      urls.filter((url) => url.trim()).length
                    }개 일괄 검사`
                  : "URL 안전 검사"}
              </>
            )}
          </button>

          {isLoading && (
            <div style={styles.progressWrapper}>
              <div style={styles.progressBar}>
                <div style={styles.progressFill} />
              </div>

              <p style={styles.progressText}>
                URL 이동 경로와 피싱 패턴을 분석 중입니다...
              </p>
            </div>
          )}

          {bulkResults.length > 0 && (
            <div style={styles.bulkResultSection}>
              <p style={styles.sectionLabel}>일괄 검사 결과</p>

              {bulkResults.map((item, index) => {
                if (item.error) {
                  return (
                    <div key={index} style={styles.bulkErrorItem}>
                      <span style={styles.bulkUrl}>{item.inputUrl}</span>
                      <span style={styles.bulkErrorText}>{item.error}</span>
                    </div>
                  );
                }

                const labelStyle = getLabelStyle(item.data.prediction_label);

                return (
                  <button
                    type="button"
                    key={index}
                    onClick={() =>
                      navigate(`/result/${item.data.id}`, {
                        state: {
                          result: item.data,
                        },
                      })
                    }
                    style={styles.bulkSuccessItem}
                  >
                    <div style={styles.bulkUrlArea}>
                      <span style={styles.bulkUrl}>{item.inputUrl}</span>

                      {item.data.is_redirected && (
                        <span style={styles.redirectSummary}>
                          ↳ 최종 URL: {item.data.final_url || "확인 불가"}
                        </span>
                      )}
                    </div>

                    {item.data.is_redirected && (
                      <span style={styles.redirectBadge}>
                        Redirect {item.data.redirect_count ?? 0}회
                      </span>
                    )}

                    <span
                      style={{
                        ...styles.resultBadge,
                        color: labelStyle.color,
                        background: labelStyle.background,
                      }}
                    >
                      {labelStyle.text}
                    </span>

                    <span style={styles.arrow}>→</span>
                  </button>
                );
              })}
            </div>
          )}

          {isLoggedIn && (
            <>
              <div style={styles.divider}>
                <div style={styles.dividerLine} />
                <span style={styles.dividerText}>최근 검사</span>
                <div style={styles.dividerLine} />
              </div>

              {historyLoading ? (
            <div style={styles.emptyRecent}>
              <p style={styles.emptyText}>검사 기록을 불러오는 중입니다...</p>
            </div>
          ) : historyError ? (
            <div style={styles.historyErrorBox}>
              <span style={styles.historyErrorText}>{historyError}</span>

              <button
                type="button"
                onClick={() => fetchHistory()}
                style={styles.retryBtn}
              >
                다시 시도
              </button>
            </div>
          ) : recentHistory.length > 0 ? (
            <>
              <div style={styles.historyHeader}>
                <span style={styles.sectionLabel}>검사 기록</span>

                <div style={styles.historySortWrapper}>
                  <button
                    type="button"
                    onClick={() => setSortDropdownOpen((prev) => !prev)}
                    style={{
                      ...styles.historySortButton,
                      ...(sortDropdownOpen
                        ? styles.historySortButtonActive
                        : {}),
                    }}
                  >
                    <span>
                      {historySortOption === "latest"
                        ? "최신순"
                        : historySortOption === "oldest"
                          ? "오래된순"
                          : historySortOption === "risk"
                            ? "위험도 높은순"
                            : "위험도 낮은순"}
                    </span>

                    <span
                      style={{
                        ...styles.dropdownArrow,
                        transform: sortDropdownOpen
                          ? "rotate(180deg)"
                          : "rotate(0deg)",
                      }}
                    >
                      ▼
                    </span>
                  </button>

                  {sortDropdownOpen && (
                    <div style={styles.historySortDropdown}>
                      {[
                        { value: "latest", label: "최신순" },
                        { value: "oldest", label: "오래된순" },
                        { value: "risk", label: "위험도 높은순" },
                        { value: "riskReverse", label: "위험도 낮은순" },
                      ].map((option) => (
                        <button
                          type="button"
                          key={option.value}
                          onClick={() =>
                            handleHistorySortChange(option.value)
                          }
                          style={{
                            ...styles.historySortOption,
                            ...(historySortOption === option.value
                              ? styles.historySortOptionActive
                              : {}),
                          }}
                        >
                          <span style={styles.checkArea}>
                            {historySortOption === option.value ? <Icon name="check-green" size={12} /> : ""}
                          </span>
                          {option.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div style={styles.recentList}>
                {currentHistoryItems.map((item) => {
                  const labelStyle = getLabelStyle(item.prediction_label);

                  return (
                    <button
                      type="button"
                      key={item.id}
                      onClick={() =>
                        navigate(`/result/${item.id}`, {
                          state: {
                            result: item,
                          },
                        })
                      }
                      style={styles.recentItem}
                    >
                      <Icon name="clock" size={14} style={{opacity:0.7}} />

                      <div style={styles.recentUrlArea}>
                        <span style={styles.recentUrl}>{item.url}</span>

                        {item.is_redirected && (
                          <span style={styles.recentFinalUrl}>
                            ↳ {item.final_url || "최종 URL 확인 불가"}
                          </span>
                        )}
                      </div>

                      {item.is_redirected && (
                        <span style={styles.redirectBadge}>Redirect</span>
                      )}

                      <span
                        style={{
                          ...styles.resultBadge,
                          color: labelStyle.color,
                          background: labelStyle.background,
                        }}
                      >
                        {labelStyle.text}
                      </span>
                    </button>
                  );
                })}
              </div>

              {historyTotalPages > 1 && (
                <>
                  <div style={styles.pagination}>
                    <button
                      type="button"
                      onClick={() =>
                        handleHistoryPageChange(historyCurrentPage - 1)
                      }
                      disabled={historyCurrentPage === 1}
                      style={{
                        ...styles.pageArrowBtn,
                        ...(historyCurrentPage === 1
                          ? styles.pageBtnDisabled
                          : {}),
                      }}
                    >
                      ←
                    </button>

                    <div style={styles.pageNumberArea}>
                      {generateHistoryPageNumbers().map((page, index) =>
                        page === "..." ? (
                          <span
                            key={`dots-${index}`}
                            style={styles.pageEllipsis}
                          >
                            ...
                          </span>
                        ) : (
                          <button
                            type="button"
                            key={page}
                            onClick={() => handleHistoryPageChange(page)}
                            style={{
                              ...styles.pageBtn,
                              ...(historyCurrentPage === page
                                ? styles.pageBtnActive
                                : {}),
                            }}
                          >
                            {page}
                          </button>
                        )
                      )}
                    </div>

                    <button
                      type="button"
                      onClick={() =>
                        handleHistoryPageChange(historyCurrentPage + 1)
                      }
                      disabled={historyCurrentPage === historyTotalPages}
                      style={{
                        ...styles.pageArrowBtn,
                        ...(historyCurrentPage === historyTotalPages
                          ? styles.pageBtnDisabled
                          : {}),
                      }}
                    >
                      →
                    </button>
                  </div>

                  <p style={styles.pageInfo}>
                    {historyStartIndex + 1} -{" "}
                    {Math.min(historyEndIndex, sortedRecentHistory.length)} /{" "}
                    {sortedRecentHistory.length}
                  </p>
                </>
              )}
            </>
              ) : (
                <div style={styles.emptyRecent}>
                  <Icon name="empty" size={28} style={{opacity:0.5}} />
                  <p style={styles.emptyText}>아직 검사한 URL이 없습니다</p>
                </div>
              )}
            </>
          )}
        </div>

        <div style={styles.infoRow}>
          {[
            {
              icon: "bolt",
              title: "즉시 분석",
              desc: "빠른 검사 결과 제공",
            },
            {
              icon: "link-green",
              title: "Redirect 추적",
              desc: "최종 이동 URL 분석",
            },
            {
              icon: "brain",
              title: "AI 기반 탐지",
              desc: "최종 URL 기반 위협 판정",
            },
          ].map((item, index) => (
            <div key={index} style={styles.infoCard}>
              <span style={styles.infoCardIcon}><Icon name={item.icon} size={28} /></span>
              <p style={styles.infoCardTitle}>{item.title}</p>
              <p style={styles.infoCardDesc}>{item.desc}</p>
            </div>
          ))}
        </div>
      </main>

      <style>{`
        @keyframes spin {
          to {
            transform: rotate(360deg);
          }
        }

        @keyframes progress {
          0% {
            width: 0%;
          }

          60% {
            width: 75%;
          }

          100% {
            width: 92%;
          }
        }

        @keyframes fadeSlideUp {
          from {
            opacity: 0;
            transform: translateY(18px);
          }

          to {
            opacity: 1;
            transform: translateY(0);
          }
        }

        @keyframes pulse {
          0%, 100% {
            opacity: 1;
          }

          50% {
            opacity: 0.4;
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
    fontFamily: "'Noto Sans KR', sans-serif",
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
    zIndex: 0,
  },

  bgCircle2: {
    position: "fixed",
    bottom: "-100px",
    left: "-80px",
    width: "360px",
    height: "360px",
    borderRadius: "50%",
    background: "radial-gradient(circle, #c8ebd8 0%, transparent 70%)",
    opacity: 0.4,
    pointerEvents: "none",
    zIndex: 0,
  },

  bgDots: {
    position: "fixed",
    inset: 0,
    backgroundImage: "radial-gradient(#4a8c6a18 1px, transparent 1px)",
    backgroundSize: "28px 28px",
    pointerEvents: "none",
    zIndex: 0,
  },

  main: {
    position: "relative",
    zIndex: 1,
    maxWidth: "760px",
    margin: "0 auto",
    padding: "60px 24px 80px",
    display: "flex",
    flexDirection: "column",
    gap: "36px",
  },

  header: {
    textAlign: "center",
    animation: "fadeSlideUp 0.5s ease both",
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
    fontWeight: "600",
    color: "#2d6b4a",
    marginBottom: "20px",
    letterSpacing: "0.3px",
  },

  badgeDot: {
    width: "7px",
    height: "7px",
    borderRadius: "50%",
    background: "#4a8c6a",
    animation: "pulse 1.8s ease infinite",
  },

  title: {
    fontSize: "clamp(28px, 4vw, 42px)",
    fontWeight: "900",
    color: "#1a4a30",
    lineHeight: 1.25,
    margin: "0 0 14px",
    letterSpacing: "-1px",
  },

  titleAccent: {
    color: "#4a8c6a",
  },

  subtitle: {
    fontSize: "15px",
    color: "#5a8a6a",
    lineHeight: 1.6,
    margin: 0,
  },

  card: {
    background: "rgba(255,255,255,0.92)",
    borderRadius: "24px",
    padding: "36px",
    boxShadow:
      "0 8px 40px rgba(74,140,106,0.12), 0 2px 8px rgba(0,0,0,0.04)",
    border: "1px solid #d8edd8",
    animation: "fadeSlideUp 0.5s 0.1s ease both",
    display: "flex",
    flexDirection: "column",
    gap: "16px",
  },

  urlList: {
    display: "flex",
    flexDirection: "column",
    gap: "10px",
  },

  urlItem: {
    display: "flex",
    flexDirection: "column",
    gap: "4px",
  },

  inputWrapper: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
    background: "#f4fbf6",
    border: "2px solid #c8e0d0",
    borderRadius: "14px",
    padding: "14px 16px",
    transition: "border-color 0.2s, box-shadow 0.2s, background 0.2s",
  },

  inputWrapperFocused: {
    border: "2px solid #4a8c6a",
    boxShadow: "0 0 0 4px rgba(74,140,106,0.12)",
    background: "#fff",
  },

  inputWrapperFlash: {
    background: "#d8f0e0",
    border: "2px solid #4a8c6a",
  },

  inputWrapperError: {
    border: "2px solid #e06060",
    boxShadow: "0 0 0 4px rgba(220,80,80,0.1)",
  },

  urlNumber: {
    fontSize: "11px",
    fontWeight: "700",
    color: "#4a8c6a",
    flexShrink: 0,
    minWidth: "18px",
  },

  inputIcon: {
    fontSize: "18px",
    flexShrink: 0,
  },

  input: {
    flex: 1,
    border: "none",
    background: "transparent",
    outline: "none",
    fontSize: "15px",
    color: "#1a4a30",
    fontFamily: "'Noto Sans KR', sans-serif",
    minWidth: 0,
  },

  clearBtn: {
    background: "none",
    border: "none",
    cursor: "pointer",
    color: "#8aaa9a",
    fontSize: "14px",
    padding: "2px 6px",
    borderRadius: "6px",
  },

  pasteBtn: {
    flexShrink: 0,
    background: "#e8f5ee",
    border: "1px solid #b8d8c8",
    color: "#4a8c6a",
    borderRadius: "8px",
    padding: "7px 10px",
    fontSize: "13px",
    fontWeight: "600",
    cursor: "pointer",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  removeBtn: {
    flexShrink: 0,
    background: "#fff0f0",
    border: "1px solid #f0b8b8",
    color: "#c04040",
    borderRadius: "8px",
    padding: "7px 10px",
    fontSize: "13px",
    cursor: "pointer",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  errorBox: {
    display: "flex",
    alignItems: "center",
    gap: "8px",
    padding: "12px 16px",
    background: "#fff5f5",
    border: "1px solid #f0b8b8",
    borderRadius: "10px",
    fontSize: "13px",
    color: "#c04040",
  },

  addBtn: {
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "6px",
    width: "100%",
    padding: "11px",
    background: "transparent",
    border: "2px dashed #b8d8c8",
    borderRadius: "12px",
    color: "#4a8c6a",
    fontSize: "14px",
    fontWeight: "600",
    cursor: "pointer",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  buttonDisabled: {
    opacity: 0.6,
    cursor: "not-allowed",
  },

  submitBtn: {
    width: "100%",
    padding: "16px",
    background: "linear-gradient(135deg, #4a8c6a, #3a7a5a)",
    color: "#fff",
    border: "none",
    borderRadius: "12px",
    fontSize: "16px",
    fontWeight: "700",
    cursor: "pointer",
    fontFamily: "'Noto Sans KR', sans-serif",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "8px",
    boxShadow: "0 4px 16px rgba(74,140,106,0.3)",
    letterSpacing: "0.3px",
  },

  submitBtnDisabled: {
    background: "#c0d8c8",
    boxShadow: "none",
    cursor: "not-allowed",
  },

  submitIcon: {
    fontSize: "17px",
  },

  loadingRow: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
  },

  spinner: {
    width: "18px",
    height: "18px",
    border: "2.5px solid rgba(255,255,255,0.3)",
    borderTopColor: "#fff",
    borderRadius: "50%",
    animation: "spin 0.8s linear infinite",
  },

  progressWrapper: {
    display: "flex",
    flexDirection: "column",
    gap: "8px",
  },

  progressBar: {
    height: "6px",
    background: "#e0ede8",
    borderRadius: "999px",
    overflow: "hidden",
  },

  progressFill: {
    height: "100%",
    background: "linear-gradient(90deg, #4a8c6a, #7abf9a)",
    borderRadius: "999px",
    animation: "progress 1.8s ease forwards",
  },

  progressText: {
    fontSize: "12px",
    color: "#6aaa8a",
    textAlign: "center",
    margin: 0,
  },

  sectionLabel: {
    fontSize: "13px",
    fontWeight: "700",
    color: "#4a8c6a",
    margin: 0,
  },

  bulkResultSection: {
    display: "flex",
    flexDirection: "column",
    gap: "8px",
  },

  bulkErrorItem: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
    padding: "12px 14px",
    background: "#fff5f5",
    border: "1px solid #f0b8b8",
    borderRadius: "10px",
  },

  bulkSuccessItem: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
    padding: "12px 14px",
    background: "#e8f5ee",
    border: "1px solid #b8d8c8",
    borderRadius: "10px",
    cursor: "pointer",
    textAlign: "left",
    width: "100%",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  bulkUrlArea: {
    flex: 1,
    minWidth: 0,
    display: "flex",
    flexDirection: "column",
    gap: "4px",
  },

  bulkUrl: {
    fontSize: "13px",
    color: "#2d6b4a",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
  },

  bulkErrorText: {
    fontSize: "12px",
    color: "#c04040",
    fontWeight: "600",
  },

  redirectSummary: {
    fontSize: "11px",
    color: "#668d76",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
  },

  redirectBadge: {
    flexShrink: 0,
    fontSize: "11px",
    fontWeight: "700",
    padding: "5px 8px",
    borderRadius: "999px",
    color: "#32694d",
    background: "#d9eee1",
  },

  resultBadge: {
    flexShrink: 0,
    fontSize: "11px",
    fontWeight: "700",
    padding: "5px 9px",
    borderRadius: "999px",
  },

  arrow: {
    fontSize: "13px",
    color: "#8aaa9a",
    flexShrink: 0,
  },

  divider: {
    display: "flex",
    alignItems: "center",
    gap: "12px",
  },

  dividerLine: {
    flex: 1,
    height: "1px",
    background: "#d8edd8",
  },

  dividerText: {
    fontSize: "12px",
    color: "#9abaa8",
    fontWeight: "500",
  },

  emptyRecent: {
    display: "flex",
    flexDirection: "column",
    alignItems: "center",
    gap: "8px",
    padding: "16px 0 4px",
  },

  emptyIcon: {
    fontSize: "28px",
    opacity: 0.5,
  },

  emptyText: {
    fontSize: "13px",
    color: "#9abaa8",
    margin: 0,
  },

  historyErrorBox: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "12px",
    padding: "12px 14px",
    borderRadius: "10px",
    background: "#fff5f5",
    border: "1px solid #f0b8b8",
  },

  historyErrorText: {
    fontSize: "13px",
    color: "#c04040",
  },

  retryBtn: {
    background: "#ffffff",
    border: "1px solid #e1b0b0",
    color: "#c04040",
    borderRadius: "8px",
    padding: "7px 10px",
    fontSize: "12px",
    fontWeight: "600",
    cursor: "pointer",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  historyHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    gap: "12px",
    marginBottom: "2px",
  },

  historySortWrapper: {
    position: "relative",
  },

  historySortButton: {
    display: "flex",
    alignItems: "center",
    gap: "7px",
    padding: "8px 12px",
    background: "#e8f5ee",
    border: "1px solid #b8d8c8",
    borderRadius: "8px",
    cursor: "pointer",
    fontSize: "12px",
    fontWeight: "600",
    color: "#4a8c6a",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  historySortButtonActive: {
    background: "#4a8c6a",
    color: "#ffffff",
    border: "1px solid #4a8c6a",
  },

  dropdownArrow: {
    fontSize: "11px",
    display: "inline-block",
    transition: "transform 0.2s",
  },

  historySortDropdown: {
    position: "absolute",
    top: "calc(100% + 6px)",
    right: 0,
    background: "#fff",
    border: "1px solid #d8edd8",
    borderRadius: "10px",
    boxShadow: "0 4px 12px rgba(74,140,106,0.15)",
    zIndex: 10,
    minWidth: "180px",
    overflow: "hidden",
  },

  historySortOption: {
    display: "flex",
    alignItems: "center",
    width: "100%",
    padding: "10px 12px",
    background: "#fff",
    border: "none",
    borderBottom: "1px solid #f1f6f3",
    cursor: "pointer",
    fontSize: "12px",
    color: "#4a8c6a",
    textAlign: "left",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  historySortOptionActive: {
    background: "#e8f5ee",
    fontWeight: "700",
  },

  checkArea: {
    display: "inline-block",
    width: "18px",
  },

  recentList: {
    display: "flex",
    flexDirection: "column",
    gap: "7px",
  },

  recentItem: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
    width: "100%",
    padding: "11px 14px",
    background: "#e8f5ee",
    border: "1px solid #b8d8c8",
    borderRadius: "10px",
    cursor: "pointer",
    textAlign: "left",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  recentIcon: {
    fontSize: "14px",
    flexShrink: 0,
    opacity: 0.7,
  },

  recentUrlArea: {
    flex: 1,
    minWidth: 0,
    display: "flex",
    flexDirection: "column",
    gap: "4px",
  },

  recentUrl: {
    fontSize: "13px",
    color: "#2d6b4a",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
  },

  recentFinalUrl: {
    fontSize: "11px",
    color: "#668d76",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
  },

  pagination: {
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "6px",
    paddingTop: "10px",
  },

  pageArrowBtn: {
    width: "32px",
    height: "32px",
    background: "#e8f5ee",
    border: "1px solid #b8d8c8",
    borderRadius: "6px",
    cursor: "pointer",
    color: "#4a8c6a",
    fontSize: "13px",
    fontWeight: "700",
  },

  pageBtnDisabled: {
    background: "#f0f0f0",
    borderColor: "#eeeeee",
    color: "#cccccc",
    cursor: "not-allowed",
  },

  pageNumberArea: {
    display: "flex",
    alignItems: "center",
    gap: "4px",
  },

  pageBtn: {
    minWidth: "32px",
    height: "32px",
    padding: "0 6px",
    background: "#ffffff",
    border: "1px solid #b8d8c8",
    borderRadius: "6px",
    cursor: "pointer",
    color: "#4a8c6a",
    fontSize: "12px",
    fontWeight: "500",
  },

  pageBtnActive: {
    background: "#4a8c6a",
    borderColor: "#4a8c6a",
    color: "#ffffff",
    fontWeight: "700",
  },

  pageEllipsis: {
    color: "#9abaa8",
    fontSize: "12px",
    padding: "0 3px",
  },

  pageInfo: {
    fontSize: "12px",
    color: "#9abaa8",
    textAlign: "center",
    margin: "0",
  },

  infoRow: {
    display: "grid",
    gridTemplateColumns: "repeat(3, 1fr)",
    gap: "16px",
    animation: "fadeSlideUp 0.5s 0.2s ease both",
  },

  infoCard: {
    background: "rgba(255,255,255,0.85)",
    border: "1px solid #d8edd8",
    borderRadius: "16px",
    padding: "20px 16px",
    textAlign: "center",
  },

  infoCardIcon: {
    fontSize: "26px",
    display: "block",
    marginBottom: "10px",
  },

  infoCardTitle: {
    fontSize: "14px",
    fontWeight: "700",
    color: "#2d6b4a",
    margin: "0 0 5px",
  },

  infoCardDesc: {
    fontSize: "12px",
    color: "#7aaa8a",
    margin: 0,
    lineHeight: 1.5,
  },
};