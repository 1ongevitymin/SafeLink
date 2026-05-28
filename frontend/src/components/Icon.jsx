// ─────────────────────────────────────────────
//  src/components/Icon.jsx
//  공용 아이콘 컴포넌트
//
//  사용법:
//    import Icon from '@/components/Icon'
//
//    <Icon name="search-white" size={18} />
//    <Icon name="warning-error" size={20} className="mr-2" />
//    <Icon name="check-green" size={16} alt="안전" />
// ─────────────────────────────────────────────

import { IconPaths } from '../assets/icons'

/**
 * @param {string}  name       - IconPaths 키 (예: "search-white")
 * @param {number}  size       - width & height px (기본값: 20)
 * @param {string}  className  - 추가 클래스
 * @param {string}  alt        - 접근성 alt 텍스트 (기본값: "")
 * @param {object}  style      - 인라인 스타일 추가
 */
function Icon({ name, size = 20, className = '', alt = '', style }) {
  const src = IconPaths[name]

  if (!src) {
    // 개발 중 오타 방지용 경고
    if (import.meta.env.DEV) {
      console.warn(`[Icon] "${name}" 은 IconPaths에 없는 키입니다.`)
    }
    return null
  }

  return (
    <img
      src={src}
      alt={alt}
      width={size}
      height={size}
      draggable={false}
      className={className}
      style={{ display: 'inline-block', flexShrink: 0, ...style }}
    />
  )
}

export default Icon
