import axios from 'axios'
import { clearAuthStorage } from '../utils/auth'

const api = axios.create({
  baseURL: '/api',
  timeout: 30000,
})

api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('access_token')
    const requestUrl = config.url || ''

    const isPublicAuthRequest =
      requestUrl.includes('/auth/login') ||
      requestUrl.includes('/auth/signup') ||
      requestUrl.includes('/auth/google') ||
      requestUrl.includes('/auth/email/send-verification')

    if (token && !isPublicAuthRequest) {
      config.headers.Authorization = `Bearer ${token}`
    }

    return config
  },
  (error) => Promise.reject(error)
)

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error.response?.status
    const requestUrl = error.config?.url || ''

    const isPublicAuthRequest =
      requestUrl.includes('/auth/login') ||
      requestUrl.includes('/auth/signup') ||
      requestUrl.includes('/auth/google') ||
      requestUrl.includes('/auth/email/send-verification')

    if (status === 401 && !isPublicAuthRequest) {
      clearAuthStorage()
    }

    return Promise.reject(error)
  }
)

export default api