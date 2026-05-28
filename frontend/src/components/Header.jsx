import { Link, useNavigate, useLocation } from 'react-router-dom'
import { useEffect, useState } from 'react'
import safelinkLogo from '../assets/safelink-logo.png'
import adminLogo from '../assets/admin_logo.png'

function Header() {
  const navigate = useNavigate()
  const location = useLocation()
  const [isLoggedIn, setIsLoggedIn] = useState(false)

  const isLoginPage = location.pathname === '/login'

  useEffect(() => {
    const accessToken = localStorage.getItem('access_token')
    const loggedIn =
      localStorage.getItem('isLoggedIn') === 'true' && Boolean(accessToken)

    setIsLoggedIn(loggedIn)
  }, [location.pathname])

  const handleLogout = () => {
    const confirmLogout = window.confirm('로그아웃 하시겠습니까?')

    if (!confirmLogout) {
      return
    }

    localStorage.removeItem('isLoggedIn')
    localStorage.removeItem('user')
    localStorage.removeItem('token')
    localStorage.removeItem('access_token')

    setIsLoggedIn(false)

    // 로그아웃했을 때만 홈 화면으로 이동
    navigate('/', { replace: true })
  }

  return (
    <>
      <nav style={styles.nav}>
        {/* 로고와 SafeLink 클릭 시 항상 URL 검사 화면으로 이동 */}
        <Link to="/check" style={styles.logo} className="logo-link">
          <img
            src={safelinkLogo}
            alt="SafeLink Logo"
            style={styles.logoIcon}
          />
          <span style={styles.logoText}>SafeLink</span>
        </Link>

        {isLoggedIn ? (
          /* 로그인 후 기존 메뉴 유지 */
          <div style={styles.navLinks}>
            <Link
              to="/admin"
              style={styles.adminLink}
              title="관리자"
              className="admin-link"
            >
              <img
                src={adminLogo}
                alt="Admin"
                style={styles.adminLogo}
              />
            </Link>

            <Link to="/dashboard" style={styles.navBtn} className="nav-btn">
              대시보드
            </Link>

            <Link to="/mypage" style={styles.navBtn} className="nav-btn">
              마이페이지
            </Link>

            <button
              type="button"
              onClick={handleLogout}
              style={styles.logoutBtn}
              className="logout-btn"
            >
              로그아웃
            </button>
          </div>
        ) : (
          /* 로그인 화면에서는 우측 로그인 버튼 숨김 */
          !isLoginPage && (
            <Link to="/login" style={styles.loginBtn} className="login-btn">
              로그인
            </Link>
          )
        )}
      </nav>

      <style>{`
        .logo-link:hover {
          opacity: 0.82;
        }

        .admin-link:hover {
          background-color: #e8f5ee;
        }

        .nav-btn:hover,
        .login-btn:hover {
          opacity: 0.9;
          box-shadow: 0 4px 12px rgba(74, 140, 106, 0.2);
        }

        .logout-btn:hover {
          opacity: 0.9;
          box-shadow: 0 4px 12px rgba(231, 76, 60, 0.2);
        }
      `}</style>
    </>
  )
}

const styles = {
  nav: {
    position: 'sticky',
    top: 0,
    zIndex: 100,
    width: '100%',
    boxSizing: 'border-box',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: '16px 40px',
    background: 'rgba(255, 255, 255, 0.95)',
    backdropFilter: 'blur(10px)',
    borderBottom: '1px solid rgba(212, 217, 211, 0.5)',
    boxShadow: '0 2px 8px rgba(0, 0, 0, 0.08)',
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  logo: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    textDecoration: 'none',
    cursor: 'pointer',
    transition: 'opacity 0.3s ease',
  },

  logoIcon: {
    width: '40px',
    height: '40px',
    objectFit: 'contain',
  },

  logoText: {
    fontSize: '18px',
    fontWeight: 900,
    color: '#2d6b4a',
    letterSpacing: '-0.5px',
    fontFamily: "'Noto Sans KR', sans-serif",
    lineHeight: 1,
  },

  navLinks: {
    display: 'flex',
    alignItems: 'center',
    gap: '20px',
  },

  adminLink: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    width: '36px',
    height: '36px',
    borderRadius: '8px',
    background: 'transparent',
    transition: 'background 0.3s ease',
    textDecoration: 'none',
    cursor: 'pointer',
    padding: 0,
    border: 'none',
  },

  adminLogo: {
    width: '24px',
    height: '24px',
    objectFit: 'contain',
  },

  navBtn: {
    padding: '8px 18px',
    background: '#4a8c6a',
    color: '#fff',
    borderRadius: '6px',
    textDecoration: 'none',
    fontSize: '13px',
    fontWeight: 600,
    transition: 'all 0.3s ease',
    cursor: 'pointer',
    border: 'none',
    display: 'inline-block',
  },

  loginBtn: {
    padding: '9px 24px',
    background: '#4a8c6a',
    color: '#fff',
    borderRadius: '999px',
    textDecoration: 'none',
    fontSize: '14px',
    fontWeight: 700,
    transition: 'all 0.3s ease',
    cursor: 'pointer',
    display: 'inline-block',
  },

  logoutBtn: {
    padding: '8px 18px',
    background: '#e74c3c',
    color: '#fff',
    border: 'none',
    borderRadius: '6px',
    fontSize: '13px',
    fontWeight: 600,
    cursor: 'pointer',
    transition: 'all 0.3s ease',
  },
}

export default Header