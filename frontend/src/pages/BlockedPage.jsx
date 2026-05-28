// ============================================================
// SafeLink BlockedPage 컴포넌트 
// ============================================================

import { useLocation, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";

export default function BlockedPage() {
  const { search } = useLocation();
  const navigate   = useNavigate();
  const params     = new URLSearchParams(search);

  const mode        = params.get("mode") || "danger";
  const originalUrl = params.get("url") || "";
  const tabId       = params.get("tabId") || "";
  const from        = params.get("from") || "checking"; // "checking" | "cached"
  const level       = params.get("level") || "DANGER";
  const safetyScore = params.get("safety_score") ?? "--";
  const riskScore   = parseFloat(params.get("risk_score") || "0");
  const predLabel   = params.get("prediction_label") || "phishing";
  const ruleReasons = params.get("rule_reasons") || "";
  const scanId      = params.get("scan_id") || "";
  const riskPct     = Math.round(riskScore * 100);

  // ============================================================
  // 스토리지 변동 이벤트 리스너 방식 (기존 while 폴링 무한루프 제거 및 최적화)
  // ============================================================
  useEffect(() => {
    if (mode !== "checking") return;
    if (!window.chrome?.storage?.local) return;

    const resultKey = `scan_result_pending_${tabId}`;

    const handleStorageChange = (changes, areaName) => {
      if (areaName !== 'local' || !changes[resultKey]) return;
      
      const newValue = changes[resultKey].newValue;
      if (!newValue) return;

      const { originalUrl: scannedUrl, result, error } = newValue;

      // 탭 아이디 및 대상 URL 매칭 검증
      if (scannedUrl !== originalUrl) return;

      // 결과를 성공적으로 읽었으므로 즉시 리스너 해제 및 스토리지 정리
      chrome.storage.onChanged.removeListener(handleStorageChange);
      chrome.storage.local.remove(resultKey);

      if (error) {
        window.location.replace(originalUrl);
        return;
      }

      if (result && result.level === 'DANGER') {
        const p = new URLSearchParams({
          mode: 'danger',
          url: originalUrl,
          level: result.level,
          safety_score: String(result.safety_score ?? ''),
          risk_score: String(result.risk_score ?? ''),
          prediction_label: result.prediction_label || '',
          rule_reasons: result.rule_reasons || '',
          scan_id: String(result.id || ''),
          from: 'checking',
        });
        window.location.replace(`/blocked?${p.toString()}`);
      } else {
        window.location.replace(originalUrl);
      }
    };

    // 컴포넌트 마운트 시점에 이미 백그라운드 스캔 결과가 도달해 있는지 선행 확인
    chrome.storage.local.get(resultKey, (data) => {
      if (data[resultKey] && data[resultKey].originalUrl === originalUrl) {
        const { result, error } = data[resultKey];
        chrome.storage.local.remove(resultKey);

        if (error || (result && result.level !== 'DANGER')) {
          window.location.replace(originalUrl);
        } else if (result && result.level === 'DANGER') {
          const p = new URLSearchParams({
            mode: 'danger',
            url: originalUrl,
            level: result.level,
            safety_score: String(result.safety_score ?? ''),
            risk_score: String(result.risk_score ?? ''),
            prediction_label: result.prediction_label || '',
            rule_reasons: result.rule_reasons || '',
            scan_id: String(result.id || ''),
            from: 'checking',
          });
          window.location.replace(`/blocked?${p.toString()}`);
        }
      } else {
        // 결과가 아직 도달하지 않았다면 이벤트 리스너 등록하여 대기
        chrome.storage.onChanged.addListener(handleStorageChange);
      }
    });

    return () => {
      if (window.chrome?.storage?.onChanged) {
        chrome.storage.onChanged.removeListener(handleStorageChange);
      }
    };
  }, [mode, originalUrl, tabId]);

  // ============================================================
  // 이벤트 핸들러
  // ============================================================
  const handleBack = () => {
    // 오리지널 히스토리 구조 설계 원안 반영
    window.history.go(-2);
  };

  const handleProceed = async () => {
    if (!originalUrl) return;
    const ok = window.confirm(
      `경고: 이 사이트는 피싱 사이트로 분석되었습니다.\n\n${originalUrl}\n\n` +
      `개인정보, 비밀번호, 결제 정보를 절대 입력하지 마세요.\n그래도 계속 진행하시겠습니까?`
    );
    if (!ok) return;

    const proceedUrl = `${window.location.origin}/blocked?proceed=1&url=${encodeURIComponent(originalUrl)}`;
    window.location.href = proceedUrl;
  };

  const handleViewReport = () => {
    const resultState = {
      result: {
        id: scanId || undefined,
        url: originalUrl,
        normalized_url: originalUrl,
        final_url: originalUrl,
        risk_score: riskScore,
        prediction_label: predLabel,
        reason: ruleReasons,
        rule_reasons: ruleReasons,
        safety_score: safetyScore !== "--" ? Number(safetyScore) : undefined,
        level: level,
        is_redirected: false,
        redirect_count: 0,
        model_version: null,
        created_at: new Date().toISOString(),
      }
    };

    if (scanId) {
      navigate(`/result/${scanId}`, { state: resultState });
    } else {
      navigate("/check");
    }
  };

  // ============================================================
  // mode=checking 렌더링 
  // ============================================================
  if (mode === "checking") {
    return (
      <CheckingView
        originalUrl={originalUrl}
        onBack={() => navigate(-1)}
      />
    );
  }

  // ============================================================
  // mode=danger 렌더링 
  // ============================================================
  return (
    <div style={s.page}>
      <div style={s.brand}>
        <img src="/phishing-detector/icons/icon32.png" alt="SafeLink" style={{ width: 28, height: 28 }} />
        <span style={{ ...s.brandName, color: "#4a8c6a" }}>SafeLink</span>
      </div>

      <div style={s.badge}>
        <PulseDot color="#c0392b" />
        위험 사이트 감지됨
      </div>

      <h1 style={s.heading}>
        <span style={s.headingTop}>이 사이트는</span>
        <span style={s.headingDanger}>피싱 사이트</span>
        <span style={s.headingBottom}>로 분석되었습니다</span>
      </h1>

      <p style={s.subtext}>
        방문하려는 페이지가 개인정보 탈취 또는 금융 사기를 목적으로 하는 악성 사이트로
        감지되었습니다. 개인정보, 비밀번호, 결제 정보를 절대 입력하지 마세요.
      </p>

      <div style={s.card}>
        <div style={s.cardHeader}><InfoIcon />분석 결과</div>
        <div style={s.urlDisplay} title={originalUrl}>{originalUrl || "--"}</div>

        <div style={s.metricsGrid}>
          <Metric label="위험 레벨"  value={level} danger />
          <Metric label="안전 점수"  value={safetyScore !== "--" ? `${safetyScore}점` : "--"} />
          <Metric label="위험도"     value={`${riskPct}%`} danger />
          <Metric label="판별 결과"  value={predLabel} danger />
        </div>

        {ruleReasons && (
          <div style={s.reasonBox}>
            <div style={s.reasonLabel}>탐지 이유</div>
            <div style={s.reasonText}>{ruleReasons}</div>
          </div>
        )}

        <div style={s.riskBarSection}>
          <div style={s.riskBarLabel}><span>위험도</span><span>{riskPct}%</span></div>
          <div style={s.riskTrack}><RiskFillBar pct={riskPct} /></div>
        </div>
      </div>

      <button 
        style={s.btnReport} 
        onClick={handleViewReport}
        onMouseEnter={e => e.currentTarget.style.background = "rgba(74,140,106,0.25)"}
        onMouseLeave={e => e.currentTarget.style.background = "rgba(74,140,106,0.15)"}
      >
        검사 결과 자세히 보기
      </button>

      <div style={s.actionRow}>
        <button 
          style={{ ...s.btnBack, flex:1 }} 
          onClick={handleBack}
          onMouseEnter={e => e.currentTarget.style.filter = "brightness(1.12)"}
          onMouseLeave={e => e.currentTarget.style.filter = "none"}
        >
          ← 이전 페이지로 돌아가기
        </button>
        <button 
          style={{ ...s.btnProceed, flex:1 }} 
          onClick={handleProceed}
          onMouseEnter={e => { e.currentTarget.style.borderColor="#c0392b"; e.currentTarget.style.color="#c0392b"; }}
          onMouseLeave={e => { e.currentTarget.style.borderColor="#a0c8b0"; e.currentTarget.style.color="#4a7a5c"; }}
        >
          위험을 감수하고 계속 진행 →
        </button>
      </div>

      <p style={s.footerNote}>
        SafeLink AI 분석 엔진에 의해 자동 차단된 페이지입니다.
        오탐(False Positive)으로 판단된다면 계속 진행을 선택하세요.
      </p>
    </div>
  );
}

// ============================================================
// 하위 서브 조각 컴포넌트들
// ============================================================
function CheckingView({ originalUrl, onBack }) {
  const [elapsed, setElapsed] = useState("0.0");

  useEffect(() => {
    const start = Date.now();
    const id = setInterval(() => setElapsed(((Date.now() - start) / 1000).toFixed(1)), 100);
    return () => clearInterval(id);
  }, []);

  return (
    <div style={s.page}>
      <div style={s.brand}>
        <img src="/phishing-detector/icons/icon32.png" alt="SafeLink" style={{ width: 28, height: 28 }} />
        <span style={{ ...s.brandName, color: "#4a7a5c" }}>SafeLink</span>
      </div>

      <div style={{ ...s.badge, borderColor:"rgba(74,140,106,0.4)", color:"#4a7a5c", background:"rgba(74,140,106,0.06)" }}>
        <PulseDot color="#4a8c6a" dim />
        피싱 여부 분석 중
      </div>

      <h1 style={s.heading}>
        <span style={s.headingTop}>방문하려는 사이트를</span>
        <span style={{ ...s.headingDanger, color:"#2e7d52", textShadow:"none", fontSize:36 }}>검사하는 중입니다</span>
        <span style={s.headingBottom}>잠시만 기다려 주세요</span>
      </h1>

      <div style={s.card}>
        <div style={s.cardHeader}><InfoIcon />분석 대상 URL</div>
        <div style={s.urlDisplay}>{originalUrl || "--"}</div>
        <div style={{ padding:"28px 18px", display:"flex", flexDirection:"column", alignItems:"center", gap:14 }}>
          <CSSSpinner />
          <p style={{ fontSize:13, color:"#4a7a5c", textAlign:"center", lineHeight:1.6, margin:0 }}>
            AI 모델이 URL 패턴, 도메인 신뢰도,<br />SSL 인증서 등을 분석하고 있습니다
          </p>
          <span style={{ fontFamily:"monospace", fontSize:11, color:"#90baa0" }}>{elapsed}s</span>
        </div>
      </div>

      <button style={{ ...s.btnProceed, maxWidth:580, width:"100%", padding:"10px 20px", fontSize:13 }} onClick={onBack}>
        ← 취소하고 이전 페이지로
      </button>
    </div>
  );
}

function Metric({ label, value, danger }) {
  return (
    <div style={s.metric}>
      <div style={s.metricLabel}>{label}</div>
      <div style={{ ...s.metricValue, ...(danger ? s.metricDanger : {}) }}>{value}</div>
    </div>
  );
}

function RiskFillBar({ pct }) {
  const [width, setWidth] = useState(0);
  useEffect(() => { const id = setTimeout(() => setWidth(pct), 80); return () => clearTimeout(id); }, [pct]);
  return <div style={{ ...s.riskFill, width:`${width}%` }} />;
}

function PulseDot({ color, dim }) {
  return (
    <>
      <style>{`@keyframes sl-pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.6;transform:scale(.85)}} .sl-pulse{animation:sl-pulse 1.4s ease-in-out infinite}`}</style>
      <span className={dim ? "" : "sl-pulse"} style={{ display:"inline-block", width:7, height:7, borderRadius:"50%", background:color, boxShadow:dim ? "none" : `0 0 8px ${color}80`, flexShrink:0 }} />
    </>
  );
}

function CSSSpinner() {
  return (
    <>
      <style>{`@keyframes sl-spin{to{transform:rotate(360deg)}} .sl-spin{width:48px;height:48px;border-radius:50%;border:3px solid #c8e8d4;border-top-color:#4a8c6a;animation:sl-spin .85s linear infinite}`}</style>
      <div className="sl-spin" />
    </>
  );
}

function InfoIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" style={{ color:"#c0392b", flexShrink:0 }}>
      <circle cx="8" cy="8" r="7"/><line x1="8" y1="5" x2="8" y2="8.5"/>
      <circle cx="8" cy="11" r="0.5" fill="currentColor"/>
    </svg>
  );
}

const s = {
  page:         { minHeight:"100vh", background:"#b8e0c8", color:"#1a3a28", fontFamily:"'Syne','DM Sans',sans-serif", display:"flex", flexDirection:"column", alignItems:"center", padding:"48px 24px 60px", gap:24 },
  brand:        { display:"flex", alignItems:"center", gap:10, opacity:0.85 },
  brandName:    { fontSize:14, fontWeight:700, letterSpacing:"0.08em" },
  badge:        { display:"flex", alignItems:"center", gap:7, padding:"6px 14px", background:"rgba(192,57,43,0.08)", border:"1px solid rgba(192,57,43,0.3)", borderRadius:999, fontSize:11, fontWeight:600, color:"#c0392b", letterSpacing:"0.06em", textTransform:"uppercase" },
  heading:      { textAlign:"center", lineHeight:1.2, display:"flex", flexDirection:"column", gap:4, margin:0 },
  headingTop:   { fontSize:20, fontWeight:600, color:"#1a3a28" },
  headingDanger:{ fontSize:44, fontWeight:900, color:"#c0392b", letterSpacing:"-0.02em", textShadow:"0 0 40px rgba(192,57,43,0.35)", lineHeight:1 },
  headingBottom:{ fontSize:20, fontWeight:600, color:"#1a3a28" },
  subtext:      { textAlign:"center", fontSize:13, lineHeight:1.65, color:"#4a7a5c", maxWidth:480, margin:0 },
  card:         { width:"100%", maxWidth:580, background:"#e8f5ee", border:"1px solid rgba(74,140,106,0.3)", borderRadius:16, overflow:"hidden", boxShadow:"0 0 40px rgba(74,140,106,0.10),0 8px 32px rgba(0,0,0,0.08)" },
  cardHeader:   { display:"flex", alignItems:"center", gap:8, padding:"14px 18px", fontSize:11, fontWeight:700, color:"#4a7a5c", letterSpacing:"0.08em", textTransform:"uppercase", borderBottom:"1px solid #a0c8b0", background:"rgba(74,140,106,0.06)" },
  urlDisplay:   { padding:"12px 18px", fontFamily:"monospace", fontSize:11, color:"#4a7a5c", wordBreak:"break-all", background:"rgba(180,220,196,0.4)", borderBottom:"1px solid #a0c8b0", lineHeight:1.5 },
  metricsGrid:  { display:"grid", gridTemplateColumns:"repeat(4,1fr)", borderBottom:"1px solid #a0c8b0" },
  metric:       { padding:"14px 12px", textAlign:"center", borderRight:"1px solid #a0c8b0" },
  metricLabel:  { fontSize:9, fontWeight:600, color:"#4a7a5c", letterSpacing:"0.08em", textTransform:"uppercase", marginBottom:6 },
  metricValue:  { fontFamily:"monospace", fontSize:13, fontWeight:600, color:"#1a3a28" },
  metricDanger: { color:"#c0392b", textShadow:"0 0 10px rgba(192,57,43,0.25)" },
  reasonBox:    { padding:"12px 18px", borderBottom:"1px solid #a0c8b0" },
  reasonLabel:  { fontSize:9, fontWeight:600, letterSpacing:"0.1em", textTransform:"uppercase", color:"#4a7a5c", marginBottom:6 },
  reasonText:   { fontFamily:"monospace", fontSize:11, color:"#d08000", lineHeight:1.55, background:"rgba(208,128,0,0.06)", border:"1px solid rgba(208,128,0,0.15)", borderRadius:6, padding:"8px 10px" },
  riskBarSection:{ padding:"14px 18px 16px" },
  riskBarLabel: { display:"flex", justifyContent:"space-between", fontSize:10, color:"#4a7a5c", fontWeight:600, marginBottom:7 },
  riskTrack:    { height:6, background:"#a8ccb8", borderRadius:999, overflow:"hidden" },
  riskFill:     { height:"100%", borderRadius:999, background:"linear-gradient(90deg,#d08000 0%,#c0392b 60%)", boxShadow:"0 0 8px rgba(192,57,43,0.4)", transition:"width 0.8s cubic-bezier(0.16,1,0.3,1)" },
  btnReport:    { display:"flex", alignItems:"center", justifyContent:"center", gap:6, padding:"11px 24px", width:"100%", maxWidth:580, background:"rgba(74,140,106,0.15)", color:"#2e7d52", border:"1px solid rgba(74,140,106,0.4)", borderRadius:10, fontSize:13, fontWeight:600, cursor:"pointer", transition:"background 0.18s", margin:"0 auto", boxSizing:"border-box" },
  btnBack:      { display:"flex", alignItems:"center", justifyContent:"center", gap:8, padding:"14px 20px", background:"#c0392b", color:"#fff", border:"none", borderRadius:10, fontSize:14, fontWeight:700, cursor:"pointer", boxShadow:"0 4px 20px rgba(192,57,43,0.25)", transition:"filter 0.18s" },
  btnProceed:   { display:"flex", alignItems:"center", justifyContent:"center", gap:8, padding:"14px 20px", background:"transparent", color:"#4a7a5c", border:"1px solid #a0c8b0", borderRadius:10, fontSize:12, fontWeight:600, cursor:"pointer", transition:"border-color 0.18s,color 0.18s" },
  actionRow:    { display:"flex", gap:10, width:"100%", maxWidth:580 },
  footerNote:   { fontSize:11, color:"#90baa0", textAlign:"center", lineHeight:1.6, maxWidth:420, margin:0 },
};