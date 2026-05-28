import { useEffect, useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import Header from "./Header";
import api from "../api/axios";
import Icon from '../components/Icon'

export default function AdminRoute({ children }) {
  const location = useLocation();
  const navigate = useNavigate();

  const [status, setStatus] = useState("checking");
  const [retryKey, setRetryKey] = useState(0);

  useEffect(() => {
    let mounted = true;

    const verifyAdmin = async () => {
      const token = localStorage.getItem("access_token");

      if (!token) {
        if (mounted) {
          setStatus("login");
        }
        return;
      }

      if (mounted) {
        setStatus("checking");
      }

      try {
        /*
          api의 baseURL이 "/api"이므로
          여기서는 "/admin/..."만 작성합니다.
        */
        await api.get("/admin/dashboard/summary");

        if (mounted) {
          setStatus("allowed");
        }
      } catch (err) {
        const responseStatus = err.response?.status;

        console.error("관리자 권한 확인 오류:", {
          status: responseStatus,
          response: err.response?.data,
        });

        if (!mounted) {
          return;
        }

        if (responseStatus === 401) {
          setStatus("login");
          return;
        }

        if (responseStatus === 403) {
          setStatus("forbidden");
          return;
        }

        setStatus("error");
      }
    };

    verifyAdmin();

    return () => {
      mounted = false;
    };
  }, [retryKey]);

  if (status === "login") {
    return (
      <Navigate
        to="/login"
        replace
        state={{
          from: location.pathname,
          message: "관리자 계정으로 로그인해주세요.",
        }}
      />
    );
  }

  if (status === "allowed") {
    return children;
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#f0f9f3]">
      <div
        className="pointer-events-none fixed -right-32 -top-32 h-[470px] w-[470px] rounded-full opacity-50"
        style={{
          background:
            "radial-gradient(circle, #b8e0c8 0%, transparent 70%)",
        }}
      />

      <div
        className="pointer-events-none fixed -bottom-24 -left-24 h-[360px] w-[360px] rounded-full opacity-40"
        style={{
          background:
            "radial-gradient(circle, #c8ebd8 0%, transparent 70%)",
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

      <Header logoTo="/" />

      <main className="relative z-10 flex min-h-[calc(100vh-74px)] items-center justify-center px-5 py-10">
        {status === "checking" && (
          <section className="w-full max-w-md rounded-[28px] border border-[#d8edd8] bg-white/95 px-8 py-12 text-center shadow-[0_10px_36px_rgba(74,140,106,0.12)]">
            <div className="mx-auto mb-5 h-9 w-9 animate-spin rounded-full border-[3px] border-[#d7eadf] border-t-[#4a8c6a]" />
            <p className="text-sm font-semibold text-[#527361]">
              관리자 권한을 확인하는 중입니다...
            </p>
          </section>
        )}

        {status === "forbidden" && (
          <section className="w-full max-w-md rounded-[28px] border border-[#d8edd8] bg-white/95 px-8 py-10 text-center shadow-[0_10px_36px_rgba(74,140,106,0.12)]">
            <div className="mx-auto mb-5 flex h-14 w-14 items-center justify-center rounded-2xl bg-red-50">
              <Icon name="lock" size={32} />
            </div>

            <h1 className="text-2xl font-extrabold text-[#1a4a30]">
              접근 권한이 없습니다
            </h1>

            <p className="mt-3 text-sm leading-6 text-[#658674]">
              관리자 권한이 부여된 계정만
              <br />
              관리자 페이지에 접근할 수 있습니다.
            </p>

            <button
              type="button"
              onClick={() => navigate("/check", { replace: true })}
              className="mt-7 rounded-xl bg-[#4a8c6a] px-6 py-3 text-sm font-bold text-white transition hover:bg-[#3a7a5a]"
            >
              URL 검사 화면으로 돌아가기
            </button>
          </section>
        )}

        {status === "error" && (
          <section className="w-full max-w-md rounded-[28px] border border-red-100 bg-white/95 px-8 py-10 text-center shadow-[0_10px_36px_rgba(74,140,106,0.12)]">
            <div className="mx-auto mb-5 flex h-14 w-14 items-center justify-center rounded-2xl bg-red-50">
              <Icon name="warning-error" size={32} />
            </div>

            <h1 className="text-2xl font-extrabold text-[#1a4a30]">
              권한 확인에 실패했습니다
            </h1>

            <p className="mt-3 text-sm leading-6 text-[#658674]">
              백엔드 서버 상태를 확인한 뒤 다시 시도해주세요.
            </p>

            <button
              type="button"
              onClick={() => setRetryKey((prev) => prev + 1)}
              className="mt-7 rounded-xl border border-[#b8d8c8] bg-white px-6 py-3 text-sm font-bold text-[#37684e] transition hover:bg-[#f0f9f3]"
            >
              다시 시도
            </button>
          </section>
        )}
      </main>
    </div>
  );
}