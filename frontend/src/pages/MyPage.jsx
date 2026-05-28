import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import Header from '../components/Header'
import api from '../api/axios'
import Icon from '../components/Icon'

// ── 비밀번호 유효성 검사 ──────────────────────────────
const validatePassword = (pw) => {
  if (pw.length < 8)   return "비밀번호는 8자 이상이어야 합니다.";
  if (pw.length > 72)  return "비밀번호는 72자 이하여야 합니다.";
  if (!/[a-zA-Z]/.test(pw)) return "영문자를 포함해야 합니다.";
  if (!/[0-9]/.test(pw))    return "숫자를 포함해야 합니다.";
  return null; // 통과
};

// ── 비밀번호 변경 모달 ────────────────────────────────
function PasswordModal({ onClose }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async () => {
    setError('');
    setSuccess('');

    // 유효성 검사
    if (!currentPassword) {
      setError('현재 비밀번호를 입력해주세요.');
      return;
    }
    const validationError = validatePassword(newPassword);
    if (validationError) {
      setError(validationError);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('새 비밀번호가 일치하지 않습니다.');
      return;
    }

    setSubmitting(true);
    try {
      // 비밀번호 변경 API 연결
      await api.put('/users/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setSuccess('비밀번호가 변경되었습니다.');
      // 1.5초 후 모달 닫기
      setTimeout(() => onClose(), 1500);
    } catch (err) {
      const msg = err.response?.data?.detail;
      if (err.response?.status === 401) {
        setError('현재 비밀번호가 올바르지 않습니다.');
      } else if (err.response?.status === 400 && msg) {
        setError(msg);
      } else {
        setError('변경 중 오류가 발생했습니다. 다시 시도해주세요.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    // 배경 오버레이
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="bg-[#f4fbf6] rounded-3xl px-10 py-8 w-full max-w-sm shadow-lg"
        onClick={(e) => e.stopPropagation()} // 내부 클릭 시 닫힘 방지
      >
        <h2 className="text-lg font-bold text-[#1a4a30] mb-6 text-center">비밀번호 변경</h2>

        <div className="flex flex-col gap-3">
          {/* 현재 비밀번호 */}
          <div>
            <label className="text-xs text-[#4a6a4a] mb-1 block">현재 비밀번호</label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              placeholder="현재 비밀번호 입력"
              className="w-full bg-[#dff0e3] rounded-full px-5 py-3 text-sm text-[#1a4a30] outline-none focus:ring-2 focus:ring-[#4a8c6a] placeholder-[#8aaa8a]"
            />
          </div>

          {/* 새 비밀번호 */}
          <div>
            <label className="text-xs text-[#4a6a4a] mb-1 block">새 비밀번호</label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="영문 + 숫자, 8~72자"
              className="w-full bg-[#dff0e3] rounded-full px-5 py-3 text-sm text-[#1a4a30] outline-none focus:ring-2 focus:ring-[#4a8c6a] placeholder-[#8aaa8a]"
            />
          </div>

          {/* 새 비밀번호 확인 */}
          <div>
            <label className="text-xs text-[#4a6a4a] mb-1 block">새 비밀번호 확인</label>
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="새 비밀번호 재입력"
              className="w-full bg-[#dff0e3] rounded-full px-5 py-3 text-sm text-[#1a4a30] outline-none focus:ring-2 focus:ring-[#4a8c6a] placeholder-[#8aaa8a]"
            />
          </div>
        </div>

        {/* 에러 / 성공 메시지 */}
        {error   && <p className="mt-3 text-xs text-red-500 text-center">{error}</p>}
        {success && <p className="mt-3 text-xs text-green-600 text-center">{success}</p>}

        {/* 버튼 */}
        <div className="flex gap-3 mt-6">
          <button
            onClick={onClose}
            className="flex-1 border border-gray-300 text-gray-400 py-3 rounded-full text-sm hover:border-gray-400 hover:text-gray-500 transition"
          >
            취소
          </button>
          <button
            onClick={handleSubmit}
            disabled={submitting}
            className="flex-1 bg-[#4a8c6a] text-white py-3 rounded-full text-sm hover:bg-[#3a7a5a] transition disabled:opacity-50"
          >
            {submitting ? '변경 중...' : '변경하기'}
          </button>
        </div>
      </div>
    </div>
  );
}

// ── 메인 컴포넌트 ─────────────────────────────────────
function MyPage() {
  const navigate = useNavigate();
  const [user, setUser] = useState({ name: '', email: '' });
  const [loading, setLoading] = useState(true);
  const [emailAlert, setEmailAlert] = useState(true);
  const [showPasswordModal, setShowPasswordModal] = useState(false); // 모달 상태

  useEffect(() => {
    const fetchUser = async () => {
      try {
        // 7-1. 내 정보 API
        const res = await api.get('/users/me');
        setUser(res.data);
      } catch (err) {
        if (err.response?.status === 401) navigate('/login');
      } finally {
        setLoading(false);
      }
    };
    fetchUser();
  }, []);

  const handleLogout = () => {
    localStorage.removeItem('access_token');
    navigate('/');
  };



  if (loading) {
    return (
      <div className="min-h-screen bg-[#d8edd8] flex items-center justify-center">
        <p className="text-[#4a6a4a] text-sm">불러오는 중...</p>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#d8edd8] flex flex-col">

      <Header showDashboard={false} showMyPage={false} />

      {/* 비밀번호 변경 모달 */}
      {showPasswordModal && (
        <PasswordModal onClose={() => setShowPasswordModal(false)} />
      )}

      <div className="flex-1 flex items-center justify-center px-8 pb-16">
        <div className="bg-[#f4fbf6] rounded-3xl px-14 py-12 w-full max-w-lg shadow-sm max-h-[calc(100vh-200px)] overflow-y-auto">

          {/* 헤더 텍스트 */}
          <div className="flex flex-col items-center mb-8">
            <h1 className="text-2xl font-bold text-[#1a4a30] tracking-wide">SafeLink</h1>
            <p className="text-sm text-[#6a8a6a] mt-1">MyPage</p>
          </div>

          <hr className="border-[#c8dfd0] mb-6" />

          {/* 이름 */}
          <div className="flex items-center bg-[#8faa8f] rounded-full px-6 py-5 gap-2 mb-4">
            <span className="text-white text-sm whitespace-nowrap min-w-[72px]">이름 :</span>
            <div className="w-px h-4 bg-white/40" />
            <span className="text-white text-sm flex-1">{user.name}</span>
          </div>

          {/* 이메일 */}
          <div className="flex items-center bg-[#8faa8f] rounded-full px-6 py-5 gap-2 mb-4">
            <span className="text-white text-sm whitespace-nowrap min-w-[72px]">이메일 :</span>
            <div className="w-px h-4 bg-white/40" />
            <span className="text-white text-sm flex-1">{user.email}</span>
          </div>

          {/* 비밀번호 변경 */}
          <div className="flex items-center bg-[#8faa8f] rounded-full px-6 py-5 gap-2 mb-6">
            <span className="text-white text-sm whitespace-nowrap min-w-[72px]">비밀번호 :</span>
            <div className="w-px h-4 bg-white/40" />
            <span className="text-white/60 text-sm flex-1">••••••••</span>
            {/* alert('준비 중') → 모달 오픈으로 변경 */}
            <button
              onClick={() => setShowPasswordModal(true)}
              className="bg-[#6a8a6a] text-white text-xs px-3 py-1.5 rounded-full hover:bg-[#5a7a5a] transition"
            >
              변경
            </button>
          </div>

          {/* 이메일 알림 토글 */}
          <div className="flex items-center justify-between px-1 mb-8">
            <span className="text-sm text-[#4a6a4a] flex items-center gap-1">
              <Icon name="email" size={15} />
              위험 탐지 이메일 알림
            </span>
            <button
              onClick={() => setEmailAlert((v) => !v)}
              className={`relative w-10 h-[22px] rounded-full transition-colors duration-200
                          ${emailAlert ? 'bg-[#4a8c6a]' : 'bg-gray-300'}`}
            >
              <span
                className={`absolute top-[3px] w-4 h-4 bg-white rounded-full shadow transition-all duration-200
                            ${emailAlert ? 'right-[3px]' : 'right-[18px]'}`}
              />
            </button>
          </div>

          {/* 버튼 */}
          <div className="flex justify-center gap-3">
            <button
              onClick={handleLogout}
              className="bg-[#7a9a7a] text-white px-10 py-3 rounded-full text-sm hover:bg-[#6a8a6a] transition"
            >
              로그아웃
            </button>
          </div>

        </div>
      </div>

    </div>
  );
}

export default MyPage;
