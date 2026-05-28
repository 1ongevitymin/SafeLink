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
import Icon from '../components/Icon'

// 현재 백엔드 이메일 발송 API가 500 오류를 반환하고 있으므로 false로 둡니다.
// 백엔드 수정 완료 후 true로 변경하세요.
const EMAIL_VERIFICATION_ENABLED = true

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

function Register() {
  const navigate = useNavigate()
  const googleClientId = import.meta.env.VITE_GOOGLE_CLIENT_ID

  const [isAgreed, setIsAgreed] = useState(false)
  const [isLoading, setIsLoading] = useState(false)
  const [isGoogleLoading, setIsGoogleLoading] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [showPasswordConfirm, setShowPasswordConfirm] = useState(false)

  const [verificationSentEmail, setVerificationSentEmail] = useState('')
  const [verificationLoading, setVerificationLoading] = useState(false)

  const [form, setForm] = useState({
    name: '',
    email: '',
    password: '',
    passwordConfirm: '',
  })

  const verificationSent =
    verificationSentEmail !== '' &&
    verificationSentEmail === form.email.trim()

  const passwordMatch =
    form.password !== '' &&
    form.passwordConfirm !== '' &&
    form.password === form.passwordConfirm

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

  const handleEmailChange = (e) => {
    const nextEmail = e.target.value

    setForm((prev) => ({
      ...prev,
      email: nextEmail,
    }))

    if (nextEmail.trim() !== verificationSentEmail) {
      setVerificationSentEmail('')
    }
  }

  const handleSendVerification = async () => {
    if (!EMAIL_VERIFICATION_ENABLED) {
      return
    }

    const email = form.email.trim()

    if (!email) {
      alert('이메일을 입력해주세요.')
      return
    }

    if (verificationLoading) {
      return
    }

    setVerificationLoading(true)

    try {
      await api.post('/auth/email/send-verification', {
        email,
      })

      setVerificationSentEmail(email)

      alert(
        '인증 메일을 보냈습니다.\n메일 안의 "이메일 인증하기" 버튼을 누른 뒤 회원가입을 진행해주세요.'
      )
    } catch (err) {
      const status = err.response?.status
      const detail = err.response?.data?.detail

      console.error('이메일 인증 메일 발송 오류:', {
        status,
        detail,
        response: err.response?.data,
      })

      if (detail === 'Email already registered') {
        alert('이미 가입된 이메일입니다.')
        return
      }

      if (status === 500) {
        alert('서버에서 인증 메일을 발송하지 못했습니다.')
        return
      }

      alert(detail || '인증 메일 발송에 실패했습니다.')
    } finally {
      setVerificationLoading(false)
    }
  }

  const handleRegister = async (e) => {
    e.preventDefault()

    const name = form.name.trim()
    const email = form.email.trim()
    const password = form.password

    if (!name) {
      alert('이름을 입력해주세요.')
      return
    }

    if (!email) {
      alert('이메일을 입력해주세요.')
      return
    }

    if (!password) {
      alert('비밀번호를 입력해주세요.')
      return
    }

    if (password.length < 8) {
      alert('비밀번호는 8자 이상이어야 합니다.')
      return
    }

    if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      alert('비밀번호에는 영문과 숫자가 각각 하나 이상 포함되어야 합니다.')
      return
    }

    if (password !== form.passwordConfirm) {
      alert('비밀번호가 일치하지 않습니다.')
      return
    }

    if (!isAgreed) {
      alert('개인정보 수집에 동의해주세요.')
      return
    }

    if (isLoading) {
      return
    }

    setIsLoading(true)

    try {
      await api.post('/auth/signup', {
        email,
        password,
        name,
      })

      alert('회원가입이 완료되었습니다.\n로그인해주세요.')
      navigate('/login', { replace: true })
    } catch (err) {
      const status = err.response?.status
      const detail = err.response?.data?.detail

      console.error('회원가입 오류:', {
        status,
        detail,
        response: err.response?.data,
      })

      if (detail === 'Email already registered') {
        alert('이미 가입된 이메일입니다.')
        return
      }

      if (detail === 'Email verification required') {
        if (EMAIL_VERIFICATION_ENABLED) {
          alert(
            '이메일 인증이 완료되지 않았습니다.\n인증 메일의 버튼을 누른 뒤 다시 회원가입해주세요.'
          )
        } else {
          alert(
            '현재 일반 회원가입은 서버의 이메일 인증 처리가 완료되어야 사용할 수 있습니다.'
          )
        }
        return
      }

      if (status === 400 || status === 422) {
        alert(detail || '회원가입 정보를 확인해주세요.')
        return
      }

      alert('회원가입 중 서버 오류가 발생했습니다.')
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
  
    try {
      const res = await api.post('/auth/google', {
        id_token: idToken,
      })
  
      const accessToken = res.data?.access_token
  
      if (!accessToken) {
        alert('Google 로그인 응답에 인증 토큰이 없습니다.')
        return
      }
  
      localStorage.setItem('access_token', accessToken)
      localStorage.setItem('isLoggedIn', 'true')
  
      navigate('/check', { replace: true })
    } catch (err) {
      const detail = err.response?.data?.detail
  
      console.error('Google 로그인 오류:', err)
      alert(detail || 'Google 로그인에 실패했습니다.')
    }
  }

  return (
    <div className="min-h-screen bg-[#d8edd8] flex flex-col">
      <Header />

      <div className="flex-1 overflow-y-auto py-8 px-4">
        <div className="flex min-h-full items-center justify-center">
          <form
            onSubmit={handleRegister}
            className="
              bg-[#f4fbf6] rounded-3xl shadow-sm
              w-full max-w-lg
              max-h-[90vh] overflow-y-auto
              px-8 py-10
              sm:px-14 sm:py-12
            "
          >
            <div className="text-center mb-8">
              <h1 className="text-2xl font-bold text-[#1a4a30] tracking-wide">
                SafeLink
              </h1>
            </div>

            <div className="grid grid-cols-1 gap-5 mb-6">
              <LabelInput
                label="이름"
                value={form.name}
                onChange={set('name')}
                autoComplete="name"
              />

              <div>
                <div className="flex gap-2">
                  <div className="flex-1">
                    <LabelInput
                      label="아이디(이메일)"
                      type="email"
                      value={form.email}
                      onChange={handleEmailChange}
                      autoComplete="email"
                    />
                  </div>

                  {EMAIL_VERIFICATION_ENABLED && (
                    <button
                      type="button"
                      onClick={handleSendVerification}
                      disabled={verificationLoading}
                      className="
                        bg-[#4a8c6a] text-white px-5 py-5 rounded-full text-sm
                        hover:bg-[#3a7a5a] transition
                        disabled:opacity-60 disabled:cursor-not-allowed
                        whitespace-nowrap font-medium
                      "
                    >
                      {verificationLoading
                        ? '발송 중...'
                        : verificationSent
                          ? '재발송'
                          : '인증하기'}
                    </button>
                  )}
                </div>

                {EMAIL_VERIFICATION_ENABLED && verificationSent && (
                  <p className="text-xs text-green-700 mt-2 ml-1">
                    인증 메일을 보냈습니다. 메일 안의 인증 버튼을 눌러주세요.
                  </p>
                )}
              </div>

              <LabelInput
                label="비밀번호"
                type="password"
                value={form.password}
                onChange={set('password')}
                autoComplete="new-password"
                showToggle
                showPassword={showPassword}
                onToggle={() => setShowPassword((prev) => !prev)}
              />

              <div>
                <LabelInput
                  label="비밀번호 확인"
                  type="password"
                  value={form.passwordConfirm}
                  onChange={set('passwordConfirm')}
                  autoComplete="new-password"
                  showToggle
                  showPassword={showPasswordConfirm}
                  onToggle={() => setShowPasswordConfirm((prev) => !prev)}
                />

                {form.passwordConfirm !== '' && (
                  <p
                    className={`text-xs mt-2 ml-1 flex items-center gap-1 ${
                      passwordMatch ? 'text-green-600' : 'text-red-500'
                    }`}
                  >
                    <Icon name={passwordMatch ? 'check-green' : 'close'} size={11} />
                    {passwordMatch
                      ? '비밀번호가 일치합니다.'
                      : '비밀번호가 일치하지 않습니다.'}
                  </p>
                )}
              </div>
            </div>

            <div className="mb-8 px-1">
              <label className="flex items-start gap-3 text-sm text-gray-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isAgreed}
                  onChange={(e) => setIsAgreed(e.target.checked)}
                  className="w-4 h-4 accent-[#4a6a4a] mt-0.5 flex-shrink-0"
                />
                본인은 만 14세 이상이며, 
                회원가입 및 개인정보 수집에 동의합니다.
              </label>
            </div>

            <div className="flex justify-center">
              <button
                type="submit"
                disabled={isLoading}
                className="
                  bg-[#4a6a4a] text-white w-full max-w-[190px] py-3 rounded-full text-sm
                  hover:bg-[#3a5a3a] transition
                  disabled:opacity-60 disabled:cursor-not-allowed
                "
              >
                {isLoading ? '처리 중...' : '확인'}
              </button>
            </div>

            <div className="mt-8 pt-6 border-t border-gray-300">
              <p className="text-center text-gray-500 text-xs mb-4">
                또는 다음으로 가입하기
              </p>

              {googleClientId ? (
                <div className="flex justify-center">
                  <GoogleLogin
                    onSuccess={handleGoogleSuccess}
                    onError={() => alert('Google 가입에 실패했습니다.')}
                    text="signup_with"
                    shape="pill"
                    size="large"
                    width="360"
                  />
                </div>
              ) : (
                <p className="text-xs text-red-500 text-center">
                  Google 로그인을 사용하려면 Client ID를 설정해야 합니다.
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

export default Register