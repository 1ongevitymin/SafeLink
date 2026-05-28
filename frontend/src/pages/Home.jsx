import { useNavigate } from 'react-router-dom'
import safelinkLogo from '../assets/safelink-logo.png' 
import peopleStat from '../assets/people-stat.png'
import Header from '../components/Header'
import Icon from '../components/Icon'

function Home() {
  const navigate = useNavigate()

  const scrollToTop = () => {
    window.scrollTo({
      top: 0,
      behavior: 'smooth',
    })
  }

  return (
    <div className="min-h-screen bg-white font-sans">
      <Header logoTo="/" />

      {/* 히어로 섹션 */}
      <section className="bg-[#b8e0c8] px-16 py-20 relative overflow-hidden min-h-[50vh] flex items-center">
        <div className="w-full max-w-6xl mx-auto flex items-center justify-between">
          <div className="z-10">
            <h1 className="text-6xl font-bold text-[#1a4a30] mb-5">SafeLink</h1>
            <p className="text-gray-600 text-base mb-10 leading-relaxed">
              AI 기반 URL 분석 기술을 활용하여 피싱 사이트를<br />
              탐지하고 사용자에게 위험 경고를 제공하는 통합 보안 서비스.
            </p>
            <div className="flex gap-3">
              <button
                onClick={() => navigate('/check')}
                className="bg-[#4a8c6a] text-white px-12 py-4 rounded-full text-base hover:bg-[#1a4a30] transition"
              >
                시작하기
              </button>
              
            </div>
          </div>
          
          {/* 장식 + 로고 */}
          <div className="relative w-64 h-64 shrink-0 flex items-center justify-center">
            <div className="absolute inset-0 bg-[#7ec9a0] rounded-full opacity-70" />
            <div className="absolute inset-6 bg-[#5ab585] rounded-full opacity-50" />
            <div className="absolute inset-12 bg-[#3a9e6a] rounded-full opacity-40" />
            
            {/* 중앙에 로고 추가 */}
            <img 
              src={safelinkLogo} 
              alt="SafeLink Logo" 
              className="relative z-10 w-24 h-24 object-contain"
            />
          </div>
        </div>
      </section>

      {/* 통계 섹션 */}
      <section className="py-20 px-16 text-center bg-white">
        <h2 className="text-4xl font-bold text-gray-800 mb-4 leading-snug">
          SafeLink를 통해 <br />피싱사이트 피해를 예방해보세요!
        </h2>

        <p className="text-gray-400 text-sm mb-10">
          지금 이 순간에도 SafeLink가 지키고 있습니다.
        </p>

        <div className="flex justify-center">
    <img
      src={peopleStat}
      alt="SafeLink 보호 현황"
      className="w-full max-w-[540px] h-auto object-contain"
    />
  </div>
</section>

        {/* 기능 소개 */}
  <section className="pb-24 px-16 max-w-6xl mx-auto w-full flex flex-col gap-8">

    {/* 카드 1 — 왼쪽 */}
    <div className="flex items-stretch">
      <div className="w-2/3 bg-[#e8f5ee] rounded-3xl p-14 flex items-center gap-8">
        <div className="w-32 h-32 bg-[#b8e0c8] rounded-full flex items-center justify-center text-6xl shrink-0">
          <Icon name="search-green" size={56} />
        </div>
        <div>
          <h3 className="font-bold text-gray-800 text-2xl mb-3">수동 URL 검사 서비스</h3>
          <p className="text-gray-500 text-base leading-relaxed">
            사용자가 의심 URL을 직접 입력하여 즉시 분석.<br />
            단일 및 다중 URL 일괄 검사를 지원합니다.
          </p>
        </div>
      </div>
      <div className="w-1/3" />
    </div>

    {/* 카드 2 — 오른쪽 */}
    <div className="flex items-stretch">
      <div className="w-1/3" />
      <div className="w-2/3 bg-[#e8f5ee] rounded-3xl p-14 flex items-center gap-8">
        <div className="w-32 h-32 bg-[#b8e0c8] rounded-full flex items-center justify-center text-6xl shrink-0">
          <Icon name="chart-teal" size={56} />
        </div>
        <div>
          <h3 className="font-bold text-gray-800 text-2xl mb-3">현재 페이지 실시간 탐지</h3>
          <p className="text-gray-500 text-base leading-relaxed">
            크롬 확장 프로그램을 통해 현재 페이지 URL을 수집.<br />
            위험 사이트 발견 시 즉시 경고 화면으로 전환합니다.
          </p>
        </div>
      </div>
    </div>

    {/* 카드 3 — 왼쪽 */}
    <div className="flex items-stretch">
      <div className="w-2/3 bg-[#e8f5ee] rounded-3xl p-14 flex items-center gap-8">
        <div className="w-32 h-32 bg-[#b8e0c8] rounded-full flex items-center justify-center text-6xl shrink-0">
          <Icon name="robot" size={56} />
        </div>
        <div>
          <h3 className="font-bold text-gray-800 text-2xl mb-3">AI 기반 피싱 분석 엔진</h3>
          <p className="text-gray-500 text-base leading-relaxed">
            URL, 패턴, 도메인 정보, 웹페이지 구조를 복합 분석.<br />
            XGBoost 모델로 신규 피싱 사이트도 즉시 탐지합니다.
          </p>
        </div>
      </div>
      <div className="w-1/3" />
    </div>

  </section>

      {/* CTA 섹션 */}
      <section className="bg-[#f0faf4] py-28 text-center px-16">
        <h2 className="text-4xl font-bold text-[#1a4a30] mb-12 leading-snug">
          더 안전하게, 더 꼼꼼하게<br />SafeLink와 시작하세요.
        </h2>
        <button
  onClick={scrollToTop}
  className="bg-[#4a8c6a] text-white px-12 py-4 rounded-full text-base hover:bg-[#3a7a5a] transition"
>
  지금 바로 시작하기
</button>
      </section>

      {/* footer */}
      <footer className="bg-white border-t border-gray-100 px-16 py-8 flex justify-between items-center text-sm text-gray-400">
        <div className="flex items-center gap-2">
          <Icon name="settings" size={16} />
          <span>경기대학교 | 154-42 Gwanggyo-ro, Yeongtong-gu, Suwon-si, Gyeonggi-do</span>
        </div>
      </footer>

    </div>
  )
}

export default Home

