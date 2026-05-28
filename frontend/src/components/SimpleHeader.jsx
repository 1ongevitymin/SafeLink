import { Link } from 'react-router-dom'
import safelinkLogo from '../assets/safelink-logo.png'

function SimpleHeader() {
  return (
    <>
      <header style={styles.header}>
        <Link to="/check" style={styles.logo} className="simple-logo-link">
          <img
            src={safelinkLogo}
            alt="SafeLink Logo"
            style={styles.logoIcon}
          />
          <span style={styles.logoText}>SafeLink</span>
        </Link>
      </header>

      <style>{`
        .simple-logo-link:hover {
          opacity: 0.82;
        }
      `}</style>
    </>
  )
}

const styles = {
  header: {
    position: "sticky",
    top: 0,
    zIndex: 100,
    width: "100%",
    boxSizing: "border-box",
    display: "flex",
    alignItems: "center",
    padding: "16px 40px",
    background: "rgba(255, 255, 255, 0.95)",
    backdropFilter: "blur(10px)",
    borderBottom: "1px solid rgba(212, 217, 211, 0.5)",
    boxShadow: "0 2px 8px rgba(0, 0, 0, 0.08)",
    fontFamily: "'Noto Sans KR', sans-serif",
  },

  logo: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
    textDecoration: "none",
    cursor: "pointer",
    transition: "opacity 0.3s ease",
  },

  logoIcon: {
    width: "40px",
    height: "40px",
    objectFit: "contain",
  },

  logoText: {
    fontSize: "18px",
    fontWeight: 900,
    color: "#2d6b4a",
    letterSpacing: "-0.5px",
    fontFamily: "'Noto Sans KR', sans-serif",
    lineHeight: 1,
  },
}

export default SimpleHeader