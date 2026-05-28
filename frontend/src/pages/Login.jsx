import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { GoogleLogin } from '@react-oauth/google'
import Header from '../components/Header'
import api from '../api/axios'
import {
  decodeJwtPayload,
  hasValidStoredToken,
  saveAuthStorage,
} from '../utils/auth'

function LabelInput({
  label,
  type = 'text',
  value,
  onChange,
  autoComplete,
  showToggle = false,
  showPassword = false,
  onToggle,
}) {
  return (
    <div className="flex items-center bg-[#8faa8f] rounded-full px-6 py-5 gap-2">
      <span className="text-white text-sm whitespace-nowrap">{label}</span>
      <div className="w-px h-4 bg-white/40" />

      <input
        type={showToggle && showPassword ? 'text' : type}
        value={value}
        onChange={onChange}
        autoComplete={autoComplete}
        className="bg-transparent text-white placeholder-white/60 outline-none text-sm flex-1 min-w-0"
      />

      {showToggle && (
        <button
          type="button"
          onClick={onToggle}
          className="text-white/80 hover:text-white transition text-sm font-medium flex-shrink-0"
        >
          {showPassword ? '숨김' : '보기'}
        </button>
      )}
    </div>
  )
}

function Login() {
  const navigate = useNavigate()
  const googleClientId = import.meta.env.VITE_GOOGLE_CLIENT_ID

  const [isLoading, setIsLoading] = useState(false)
  const [isGoogleLoading, setIsGoogleLoading] = useState(false)
  const [showPassword, setShowPassword] = useState(false)

  const [form, setForm] = useState({
    email: '',
    password: '',
  })

  useEffect(() => {
    if (hasValidStoredToken()) {
      localStorage.setItem('isLoggedIn', 'true')
      navigate('/check', { replace: true })
    }
  }, [navigate])

  const set = (key) => (e) => {
    setForm((prev) => ({
      ...prev,
      [key]: e.target.value,
    }))
  }

  const handleLogin = async (e) => {
    e.preventDefault()

    const email = form.email.trim()
    const password = form.password

    if (!email) {
      alert('이메일을 입력해주세요.')
      return
    }

    if (!password) {
      alert('비밀번호를 입력해주세요.')
      return
    }

    if (isLoading) {
      return
    }

    setIsLoading(true)

    try {
      const params = new URLSearchParams()
      params.append('username', email)
      params.append('password', password)

      const res = await api.post('/auth/login', params, {
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
      })

      const accessToken = res.data?.access_token

      if (!accessToken) {
        alert('로그인 응답에 인증 토큰이 없습니다.')
        return
      }

      saveAuthStorage(accessToken, {
        id: email,
        name: email,
      })

      navigate('/check', { replace: true })
    } catch (err) {
      const status = err.response?.status
      const detail = err.response?.data?.detail

      console.error('로그인 오류:', {
        status,
        detail,
        response: err.response?.data,
      })

      if (status === 401) {
        alert('이메일 또는 비밀번호가 올바르지 않습니다.')
        return
      }

      if (status === 403) {
        alert('사용할 수 없는 계정입니다.')
        return
      }

      if (status === 422) {
        alert('로그인 요청 형식을 확인해주세요.')
        return
      }

      alert(detail || '로그인 중 서버 오류가 발생했습니다.')
    } finally {
      setIsLoading(false)
    }
  }

  const handleGoogleSuccess = async (credentialResponse) => {
    const idToken = credentialResponse?.credential

    if (!idToken) {
      alert('Google 인증 토큰을 받지 못했습니다.')
      return
    }

    if (isGoogleLoading) {
      return
    }

    setIsGoogleLoading(true)

    try {
      const res = await api.post('/auth/google', {
        id_token: idToken,
      })

      const accessToken = res.data?.access_token

      if (!accessToken) {
        alert('Google 로그인 응답에 인증 토큰이 없습니다.')
        return
      }

      let googleUser = null

      try {
        const payload = decodeJwtPayload(idToken)

        googleUser = {
          id: payload.email || '',
          name: payload.name || payload.email || '',
        }
      } catch (error) {
        googleUser = null
      }

      saveAuthStorage(accessToken, googleUser)
      navigate('/check', { replace: true })
    } catch (err) {
      const detail = err.response?.data?.detail

      console.error('Google 로그인 오류:', err)

      if (detail === 'Invalid Google token') {
        alert('유효하지 않은 Google 인증 정보입니다.')
        return
      }

      alert(detail || 'Google 로그인에 실패했습니다.')
    } finally {
      setIsGoogleLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#d8edd8] flex flex-col">
      <Header />

      <div className="flex-1 overflow-y-auto py-8 px-4">
        <div className="flex min-h-full items-center justify-center">
          <form
            onSubmit={handleLogin}
            className="
              bg-[#f4fbf6] rounded-3xl shadow-sm
              w-full max-w-lg
              px-8 py-10
              sm:px-14 sm:py-12
            "
          >
            <div className="text-center mb-8">
              <h1 className="text-2xl font-bold text-[#1a4a30] tracking-wide">
                SAFELINK
              </h1>
            </div>

            <div className="grid grid-cols-1 gap-5 mb-8">
              <LabelInput
                label="아이디(이메일)"
                type="email"
                value={form.email}
                onChange={set('email')}
                autoComplete="email"
              />

              <LabelInput
                label="비밀번호"
                type="password"
                value={form.password}
                onChange={set('password')}
                autoComplete="current-password"
                showToggle
                showPassword={showPassword}
                onToggle={() => setShowPassword((prev) => !prev)}
              />
            </div>

            <div className="flex justify-center gap-4 mb-8">
              <button
                type="button"
                onClick={() => navigate('/register')}
                className="
                  bg-[#7a9a7a] text-white px-10 py-3 rounded-full text-sm
                  hover:bg-[#6a8a6a] transition
                "
              >
                회원가입
              </button>

              <button
                type="submit"
                disabled={isLoading}
                className="
                  bg-[#4a6a4a] text-white px-10 py-3 rounded-full text-sm
                  hover:bg-[#3a5a3a] transition
                  disabled:opacity-60 disabled:cursor-not-allowed
                "
              >
                {isLoading ? '로그인 중...' : '로그인'}
              </button>
            </div>

            <div className="pt-6 border-t border-gray-300">
              <p className="text-center text-gray-500 text-xs mb-4">
                또는 다음으로 로그인하기
              </p>

              {googleClientId ? (
                <div className="flex justify-center">
                  <GoogleLogin
                    onSuccess={handleGoogleSuccess}
                    onError={() => alert('Google 로그인에 실패했습니다.')}
                    text="signin_with"
                    shape="pill"
                    size="large"
                    width="360"
                  />
                </div>
              ) : (
                <p className="text-xs text-red-500 text-center">
                  Google 로그인을 사용하려면 .env.local에 Client ID를 설정해야 합니다.
                </p>
              )}

              {isGoogleLoading && (
                <p className="text-center text-xs text-gray-500 mt-3">
                  Google 계정 처리 중...
                </p>
              )}
            </div>
          </form>
        </div>
      </div>
    </div>
  )
}

export default Login