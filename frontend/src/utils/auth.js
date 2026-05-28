export function clearAuthStorage() {
    localStorage.removeItem('access_token')
    localStorage.removeItem('isLoggedIn')
    localStorage.removeItem('user')
  }
  
  export function decodeJwtPayload(token) {
    const payload = token?.split('.')[1]
  
    if (!payload) {
      throw new Error('Invalid token')
    }
  
    const base64 = payload.replace(/-/g, '+').replace(/_/g, '/')
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=')
    const binary = atob(padded)
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0))
    const json = new TextDecoder().decode(bytes)
  
    return JSON.parse(json)
  }
  
  export function hasValidStoredToken() {
    const accessToken = localStorage.getItem('access_token')
  
    if (!accessToken) {
      return false
    }
  
    try {
      const payload = decodeJwtPayload(accessToken)
  
      if (!payload.exp || payload.exp * 1000 <= Date.now()) {
        clearAuthStorage()
        return false
      }
  
      return true
    } catch (error) {
      clearAuthStorage()
      return false
    }
  }
  
  export function saveAuthStorage(accessToken, user = null) {
    localStorage.setItem('access_token', accessToken)
    localStorage.setItem('isLoggedIn', 'true')
  
    if (user) {
      localStorage.setItem('user', JSON.stringify(user))
    }
  }