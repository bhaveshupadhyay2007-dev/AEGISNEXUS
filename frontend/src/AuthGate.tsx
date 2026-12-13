import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import {
  apiFetch,
  clearAccessToken,
  getAccessToken,
  saveAccessToken,
} from './api'
import './Auth.css'

export interface AuthUser {
  id: number
  email: string
  role: 'admin' | 'security_analyst' | 'viewer'
  is_active: boolean
  created_at: string
}

interface AuthResponse {
  user: AuthUser
  token: {
    access_token: string
    token_type: string
    expires_in: number
  }
}

interface AuthGateProps {
  children: (user: AuthUser, onLogout: () => void) => ReactNode
}

async function responseMessage(response: Response): Promise<string> {
  try {
    const data = await response.json()
    return data.detail || data.message || 'Something went wrong.'
  } catch {
    return 'Unable to process the server response.'
  }
}

export default function AuthGate({ children }: AuthGateProps) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [checking, setChecking] = useState(true)
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const logout = useCallback(() => {
    clearAccessToken()
    setUser(null)
    setPassword('')
    setError('')
    setMode('login')
  }, [])

  useEffect(() => {
    const handleUnauthorized = () => logout()

    window.addEventListener('aegisnexus:unauthorized', handleUnauthorized)

    return () => {
      window.removeEventListener(
        'aegisnexus:unauthorized',
        handleUnauthorized,
      )
    }
  }, [logout])

  useEffect(() => {
    let active = true

    async function validateSession() {
      const token = getAccessToken()

      if (!token) {
        if (active) setChecking(false)
        return
      }

      try {
        const response = await apiFetch('/api/v1/auth/me')

        if (!response.ok) {
          clearAccessToken()
          if (active) setUser(null)
          return
        }

        const profile: AuthUser = await response.json()

        if (active) setUser(profile)
      } catch {
        clearAccessToken()
        if (active) setUser(null)
      } finally {
        if (active) setChecking(false)
      }
    }

    void validateSession()

    return () => {
      active = false
    }
  }, [])

  async function loginUser(loginEmail: string, loginPassword: string) {
    const response = await fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: loginEmail,
        password: loginPassword,
      }),
    })

    if (!response.ok) {
      throw new Error(await responseMessage(response))
    }

    const data: AuthResponse = await response.json()

    if (!data.token?.access_token || !data.user) {
      throw new Error('The server returned an invalid login response.')
    }

    saveAccessToken(data.token.access_token)
    setUser(data.user)
    setPassword('')
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setLoading(true)

    try {
      if (mode === 'register') {
        const registrationResponse = await fetch('/api/v1/auth/register', {
          method: 'POST',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ email, password }),
        })

        if (!registrationResponse.ok) {
          throw new Error(await responseMessage(registrationResponse))
        }
      }

      await loginUser(email, password)
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Authentication failed.',
      )
    } finally {
      setLoading(false)
    }
  }

  if (checking) {
    return (
      <div className="auth-loading">
        <div className="auth-loader" />
        <span>VERIFYING SECURE SESSION</span>
      </div>
    )
  }

  if (user) {
    return <>{children(user, logout)}</>
  }

  return (
    <main className="auth-screen">
      <div className="auth-glow auth-glow-one" />
      <div className="auth-glow auth-glow-two" />

      <section className="auth-card">
        <div className="auth-brand">
          <div className="auth-brand-icon">A</div>
          <div>
            <div className="auth-brand-name">AEGISNEXUS</div>
            <div className="auth-brand-caption">CLOUD SECURITY PLATFORM</div>
          </div>
        </div>

        <div className="auth-divider" />

        <div className="auth-heading">
          <span className="auth-eyebrow">
            <span className="auth-status-dot" />
            SECURE ACCESS PORTAL
          </span>
          <h1>{mode === 'login' ? 'Welcome back.' : 'Create your account.'}</h1>
          <p>
            {mode === 'login'
              ? 'Authenticate to access your security command center.'
              : 'Register to get read-only access to the platform.'}
          </p>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>
          <label htmlFor="auth-email">EMAIL ADDRESS</label>
          <input
            id="auth-email"
            type="email"
            autoComplete="email"
            placeholder="you@example.com"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />

          <label htmlFor="auth-password">PASSWORD</label>
          <input
            id="auth-password"
            type="password"
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
            placeholder={mode === 'register' ? 'Minimum 12 characters' : 'Enter your password'}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            minLength={mode === 'register' ? 12 : 1}
            maxLength={128}
            required
          />

          {mode === 'register' && (
            <p className="auth-password-hint">
              Use 12–128 characters with at least one uppercase letter,
              lowercase letter and number.
            </p>
          )}

          {error && (
            <div className="auth-error" role="alert">
              {error}
            </div>
          )}

          <button className="auth-submit" type="submit" disabled={loading}>
            {loading
              ? 'PLEASE WAIT...'
              : mode === 'login'
                ? 'AUTHENTICATE'
                : 'CREATE ACCOUNT'}
            <span>→</span>
          </button>
        </form>

        <div className="auth-switch">
          {mode === 'login' ? "Don't have an account?" : 'Already registered?'}
          <button
            type="button"
            onClick={() => {
              setMode(mode === 'login' ? 'register' : 'login')
              setError('')
            }}
          >
            {mode === 'login' ? 'Create account' : 'Sign in'}
          </button>
        </div>

        <div className="auth-footer">
          <span><i /> ENCRYPTED SESSION</span>
          <span>AEGISNEXUS · ACCESS CONTROL</span>
        </div>
      </section>
    </main>
  )
}
