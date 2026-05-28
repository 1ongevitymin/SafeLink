// ─────────────────────────────────────────────
//  src/assets/icons/index.js
//  아이콘 SVG 경로 중앙 관리
//  사용법: import { IconPaths } from '@/assets/icons'
// ─────────────────────────────────────────────

import warningError    from './icon-warning-error.svg'
import warningCaution  from './icon-warning-caution.svg'

import searchWhite     from './icon-search-white.svg'
import searchGreen     from './icon-search-green.svg'
import searchZoom      from './icon-search-zoom.svg'

import checkGreen      from './icon-check-green.svg'
import checkWhite      from './icon-check-white.svg'

import close           from './icon-close.svg'
import empty           from './icon-empty.svg'

import linkWhite       from './icon-link-white.svg'
import linkGreen       from './icon-link-green.svg'

import chartGreen      from './icon-chart-green.svg'
import chartTeal       from './icon-chart-teal.svg'
import trend           from './icon-trend.svg'

import siren           from './icon-siren.svg'
import shield          from './icon-shield.svg'
import settings        from './icon-settings.svg'
import clipboard       from './icon-clipboard.svg'
import clock           from './icon-clock.svg'

import user            from './icon-user.svg'
import globe           from './icon-globe.svg'
import receipt         from './icon-receipt.svg'
import folder          from './icon-folder.svg'
import email           from './icon-email.svg'

import bolt            from './icon-bolt.svg'
import brain           from './icon-brain.svg'
import robot           from './icon-robot.svg'
import lock            from './icon-lock.svg'

export const IconPaths = {
  // ⚠ 경고
  'warning-error':   warningError,    // #c04040  에러/위험
  'warning-caution': warningCaution,  // #E07B18  주의

  // 🔍 검색
  'search-white':    searchWhite,     // #ffffff  버튼 위
  'search-green':    searchGreen,     // #4a8c6a  카드/일반
  'search-zoom':     searchZoom,      // #4a8c6a  AdminDashboard 검색

  // ✓ 체크
  'check-green':     checkGreen,      // #1A9E5C  안전 뱃지
  'check-white':     checkWhite,      // #ffffff  인증 완료

  // ✕ 닫기
  'close':           close,           // #9ca3af

  // 📭 빈 목록
  'empty':           empty,           // #9ca3af

  // 🔗 링크
  'link-white':      linkWhite,       // #ffffff  버튼 위
  'link-green':      linkGreen,       // #37684e  보조 버튼

  // 📊 차트
  'chart-green':     chartGreen,      // #37684e  보조 버튼
  'chart-teal':      chartTeal,       // #4a8c6a  카드/일반
  'trend':           trend,           // #4a8c6a  빈 통계 표시

  // 🚨 사이렌
  'siren':           siren,           // #B02510

  // 🛡 방패
  'shield':          shield,          // #1A9E5C

  // ⚙ 설정
  'settings':        settings,        // #6b7280

  // 📋 클립보드
  'clipboard':       clipboard,       // #4a8c6a

  // 🕒 시계
  'clock':           clock,           // #9ca3af

  // 👤 사용자
  'user':            user,            // #4a8c6a  AdminDashboard 탭

  // 🌐 글로브
  'globe':           globe,           // #4a8c6a  AdminDashboard 탭

  // 🧾 영수증
  'receipt':         receipt,         // #4a8c6a  AdminDashboard 탭

  // 🗂️ 폴더
  'folder':          folder,          // #4a8c6a  CommunityDB 탭

  // 📧 이메일
  'email':           email,           // #4a8c6a  MyPage 알림

  // ⚡ 번개
  'bolt':            bolt,            // #4a8c6a  CheckUrl 안내 카드

  // 🧠 뇌
  'brain':           brain,           // #4a8c6a  CheckUrl AI 탐지

  // 🤖 로봇
  'robot':           robot,           // #4a8c6a  Home 기능 카드

    // 🔒 잠금
  'lock':            lock,            // #B02510  AdminRoute 접근 금지
}
