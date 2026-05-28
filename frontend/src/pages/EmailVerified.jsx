import { useNavigate } from 'react-router-dom'
import Header from '../components/Header'
import Icon from '../components/Icon'

function EmailVerified() {
  const navigate = useNavigate()

  return (
    <div className="min-h-screen bg-[#d8edd8] flex flex-col">
      <Header />

      <div className="flex-1 flex items-center justify-center px-4 py-10">
        <div className="bg-[#f4fbf6] rounded-3xl shadow-sm w-full max-w-md px-8 py-12 text-center">
          <div className="w-16 h-16 mx-auto mb-6 rounded-full bg-[#4a8c6a] text-white flex items-center justify-center text-3xl font-bold">
            <Icon name="check-white" size={32} />
          </div>

          <h1 className="text-2xl font-bold text-[#1a4a30] mb-4">
            이메일 인증 완료
          </h1>

          <p className="text-gray-600 text-sm leading-6 mb-8">
            이메일 인증이 완료되었습니다.
            <br />
            회원가입을 계속 진행해주세요.
          </p>

          <button
            type="button"
            onClick={() => navigate('/register')}
            className="
              bg-[#4a6a4a] text-white px-10 py-3 rounded-full text-sm
              hover:bg-[#3a5a3a] transition
            "
          >
            회원가입으로 이동
          </button>
        </div>
      </div>
    </div>
  )
}

export default EmailVerified