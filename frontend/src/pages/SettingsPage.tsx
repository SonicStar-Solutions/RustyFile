import { useCallback, useEffect, useState } from 'react'
import { Copy, Plus, Trash } from 'iconoir-react'
import { api } from '../api/client'
import { formatDate, formatSize } from '../lib/format'

interface ApiToken {
  id: number
  name: string
  prefix: string
  created_at: number
  last_used_at: number | null
  expires_at: number | null
}

interface CreatedApiToken extends ApiToken {
  /** Plaintext token, present only in the creation response. */
  token: string
}

interface TwoFactorSetup {
  secret: string
  otpauth_uri: string
}

interface SystemStats {
  files: number
  directories: number
  total_bytes: number
  trash_entries: number
  trash_bytes: number
  version_entries: number
  versions_bytes: number
  thumbnails_bytes: number
  db_bytes: number
}

function formatUnix(seconds: number | null): string {
  if (seconds === null) return 'NEVER'
  if (seconds * 1000 <= Date.now()) return 'EXPIRED'
  return formatDate(new Date(seconds * 1000).toISOString())
}

function Section({
  title,
  hint,
  children,
}: {
  title: string
  hint?: string
  children: React.ReactNode
}) {
  return (
    <section className="border border-borders bg-surface">
      <div className="px-4 py-3 border-b border-borders">
        <span className="font-mono text-[12px] uppercase tracking-widest text-text-main">
          {title}
        </span>
        {hint && (
          <p className="font-mono text-[10px] text-muted uppercase tracking-wider mt-0.5">
            {hint}
          </p>
        )}
      </div>
      <div className="p-4 space-y-3">{children}</div>
    </section>
  )
}

function Field({
  value,
  onChange,
  placeholder,
  type = 'text',
}: {
  value: string
  onChange: (value: string) => void
  placeholder: string
  type?: string
}) {
  return (
    <input
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      type={type}
      className="w-full h-10 px-3 bg-background border border-borders font-mono text-[12px] text-text-main placeholder:text-muted/60 focus:outline-none focus:border-primary"
    />
  )
}

const buttonClass =
  'h-10 px-4 border border-borders font-mono text-[12px] uppercase tracking-widest text-text-main hover:border-primary hover:text-primary transition-colors disabled:opacity-50'

export default function SettingsPage() {
  const [tokens, setTokens] = useState<ApiToken[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<CreatedApiToken | null>(null)
  const [copied, setCopied] = useState(false)

  // Password change
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [passwordBusy, setPasswordBusy] = useState(false)

  // Two-factor authentication
  const [twoFactorEnabled, setTwoFactorEnabled] = useState<boolean | null>(null)
  const [twoFactorSetup, setTwoFactorSetup] = useState<TwoFactorSetup | null>(null)
  const [otpCode, setOtpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [disablePassword, setDisablePassword] = useState('')
  const [disableCode, setDisableCode] = useState('')

  // Storage stats
  const [stats, setStats] = useState<SystemStats | null>(null)

  const load = useCallback(async () => {
    setError(null)
    try {
      const res = await api.get<{ tokens: ApiToken[] }>('/api/tokens')
      setTokens(res.tokens)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load API tokens')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
    api
      .get<{ enabled: boolean }>('/api/auth/2fa/status')
      .then((res) => setTwoFactorEnabled(res.enabled))
      .catch(() => setTwoFactorEnabled(null))
    api
      .get<SystemStats>('/api/system/stats')
      .then(setStats)
      .catch(() => setStats(null))
  }, [load])

  const handleCreate = useCallback(async () => {
    if (creating) return
    setCreating(true)
    setError(null)
    try {
      const res = await api.post<CreatedApiToken>('/api/tokens', {
        name: name.trim() || 'mobile',
      })
      setCreated(res)
      setCopied(false)
      setName('')
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create token')
    } finally {
      setCreating(false)
    }
  }, [creating, name, load])

  const handleRevoke = useCallback(
    async (id: number) => {
      if (!window.confirm('Revoke this token? Clients using it will be signed out.')) return
      setError(null)
      try {
        await api.delete(`/api/tokens/${id}`)
        setTokens((prev) => prev.filter((t) => t.id !== id))
        if (created?.id === id) setCreated(null)
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to revoke token')
      }
    },
    [created],
  )

  const handleCopy = useCallback(async (value: string) => {
    await navigator.clipboard.writeText(value)
    setCopied(true)
  }, [])

  const handleChangePassword = useCallback(async () => {
    if (passwordBusy) return
    if (newPassword !== confirmPassword) {
      setError('New passwords do not match')
      return
    }
    setPasswordBusy(true)
    setError(null)
    setNotice(null)
    try {
      await api.post('/api/auth/password', {
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      setNotice('Password updated')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to change password')
    } finally {
      setPasswordBusy(false)
    }
  }, [passwordBusy, currentPassword, newPassword, confirmPassword])

  const handleSetup2fa = useCallback(async () => {
    setError(null)
    setNotice(null)
    try {
      const res = await api.post<TwoFactorSetup>('/api/auth/2fa/setup')
      setTwoFactorSetup(res)
      setRecoveryCodes(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start 2FA setup')
    }
  }, [])

  const handleEnable2fa = useCallback(async () => {
    setError(null)
    try {
      const res = await api.post<{ recovery_codes: string[] }>('/api/auth/2fa/enable', {
        code: otpCode.trim(),
      })
      setRecoveryCodes(res.recovery_codes)
      setTwoFactorSetup(null)
      setTwoFactorEnabled(true)
      setOtpCode('')
      setNotice('Two-factor authentication enabled')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to enable 2FA')
    }
  }, [otpCode])

  const handleDisable2fa = useCallback(async () => {
    setError(null)
    try {
      await api.post('/api/auth/2fa/disable', {
        password: disablePassword,
        otp: disableCode.trim(),
      })
      setDisablePassword('')
      setDisableCode('')
      setTwoFactorEnabled(false)
      setRecoveryCodes(null)
      setNotice('Two-factor authentication disabled')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to disable 2FA')
    }
  }, [disablePassword, disableCode])

  return (
    <div className="flex-1 overflow-y-auto p-5 md:p-8">
      <div className="max-w-3xl mx-auto space-y-6">
        <header>
          <h2 className="font-mono text-lg font-bold uppercase tracking-widest text-text-main">
            Settings
          </h2>
          <p className="font-mono text-[11px] text-muted uppercase tracking-wider mt-1">
            Account security and API access for mobile and third-party clients
          </p>
        </header>

        {error && (
          <div className="border border-borders bg-surface px-4 py-2.5 font-mono text-[12px] text-primary uppercase tracking-widest">
            [ ERROR: {error} ]
          </div>
        )}
        {notice && (
          <div className="border border-borders bg-surface px-4 py-2.5 font-mono text-[12px] text-text-main uppercase tracking-widest">
            [ {notice} ]
          </div>
        )}

        <Section title="Password" hint="Used for the web session and to manage 2FA">
          <Field
            value={currentPassword}
            onChange={setCurrentPassword}
            placeholder="CURRENT PASSWORD"
            type="password"
          />
          <Field
            value={newPassword}
            onChange={setNewPassword}
            placeholder="NEW PASSWORD"
            type="password"
          />
          <Field
            value={confirmPassword}
            onChange={setConfirmPassword}
            placeholder="CONFIRM NEW PASSWORD"
            type="password"
          />
          <button
            type="button"
            onClick={() => void handleChangePassword()}
            disabled={passwordBusy || !currentPassword || !newPassword}
            className={buttonClass}
          >
            {passwordBusy ? 'UPDATING...' : 'UPDATE PASSWORD'}
          </button>
        </Section>

        <Section
          title="Two-Factor Authentication"
          hint={
            twoFactorEnabled === null
              ? 'STATUS UNKNOWN'
              : twoFactorEnabled
                ? 'ENABLED (TOTP)'
                : 'DISABLED'
          }
        >
          {recoveryCodes && (
            <div className="border border-primary/40 bg-primary/5 p-3 space-y-2">
              <p className="font-mono text-[11px] text-primary uppercase tracking-wider">
                Save these recovery codes now — they are shown only once.
              </p>
              <div className="grid grid-cols-2 gap-1">
                {recoveryCodes.map((code) => (
                  <code key={code} className="font-mono text-[12px] text-text-main">
                    {code}
                  </code>
                ))}
              </div>
            </div>
          )}

          {twoFactorEnabled === false && !twoFactorSetup && (
            <button type="button" onClick={() => void handleSetup2fa()} className={buttonClass}>
              SET UP 2FA
            </button>
          )}

          {twoFactorSetup && (
            <div className="space-y-3">
              <p className="font-mono text-[11px] text-muted uppercase tracking-wider">
                Add this secret to your authenticator app, then enter the 6-digit code.
              </p>
              <code className="block break-all font-mono text-[12px] text-text-main bg-background border border-borders px-2 py-1.5">
                {twoFactorSetup.secret}
              </code>
              <Field value={otpCode} onChange={setOtpCode} placeholder="6-DIGIT CODE" />
              <button type="button" onClick={() => void handleEnable2fa()} className={buttonClass}>
                ENABLE 2FA
              </button>
            </div>
          )}

          {twoFactorEnabled && (
            <div className="space-y-3">
              <Field
                value={disablePassword}
                onChange={setDisablePassword}
                placeholder="PASSWORD"
                type="password"
              />
              <Field
                value={disableCode}
                onChange={setDisableCode}
                placeholder="TOTP CODE (OR USE A RECOVERY CODE)"
              />
              <button
                type="button"
                onClick={() => void handleDisable2fa()}
                disabled={!disablePassword || !disableCode}
                className={buttonClass}
              >
                DISABLE 2FA
              </button>
            </div>
          )}
        </Section>

        <Section title="Storage" hint="Usage of the data root and internal directories">
          {stats ? (
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-2">
              {(
                [
                  ['FILES', `${stats.files} (${stats.directories} dirs)`],
                  ['DATA', formatSize(stats.total_bytes)],
                  ['TRASH', `${stats.trash_entries} · ${formatSize(stats.trash_bytes)}`],
                  ['VERSIONS', `${stats.version_entries} · ${formatSize(stats.versions_bytes)}`],
                  ['THUMBNAILS', formatSize(stats.thumbnails_bytes)],
                  ['DATABASE', formatSize(stats.db_bytes)],
                ] as const
              ).map(([label, value]) => (
                <div key={label} className="flex items-center justify-between gap-4 border-b border-borders/50 pb-1">
                  <dt className="font-mono text-[10px] text-muted uppercase tracking-widest">
                    {label}
                  </dt>
                  <dd className="font-mono text-[12px] text-text-main">{value}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <div className="font-mono text-[12px] text-muted uppercase tracking-widest">
              [ UNAVAILABLE ]
            </div>
          )}
        </Section>

        <Section title="API Tokens" hint="For mobile clients: Authorization: Bearer rf_…">
          <div className="flex flex-col sm:flex-row gap-2">
            <Field value={name} onChange={setName} placeholder="TOKEN NAME (E.G. PHONE)" />
            <button
              type="button"
              onClick={() => void handleCreate()}
              disabled={creating}
              className={`${buttonClass} flex items-center justify-center gap-2`}
            >
              <Plus width={14} height={14} strokeWidth={2} />
              {creating ? 'CREATING...' : 'CREATE'}
            </button>
          </div>

          {created && (
            <div className="border border-primary/40 bg-primary/5 p-3 space-y-2">
              <p className="font-mono text-[11px] text-primary uppercase tracking-wider">
                Copy this token now — it is shown only once.
              </p>
              <div className="flex items-center gap-2">
                <code className="flex-1 min-w-0 truncate font-mono text-[12px] text-text-main bg-background border border-borders px-2 py-1.5">
                  {created.token}
                </code>
                <button
                  type="button"
                  onClick={() => void handleCopy(created.token)}
                  className="p-1.5 text-muted hover:text-primary transition-colors"
                  aria-label="Copy token"
                  title="Copy"
                >
                  <Copy width={15} height={15} strokeWidth={2} />
                </button>
              </div>
              {copied && (
                <span className="font-mono text-[10px] text-muted uppercase tracking-wider">
                  Copied to clipboard
                </span>
              )}
            </div>
          )}

          {loading ? (
            <div className="font-mono text-[12px] text-muted uppercase tracking-widest">
              [ LOADING... ]
            </div>
          ) : tokens.length === 0 ? (
            <div className="font-mono text-[12px] text-muted uppercase tracking-widest">
              [ NO API TOKENS ]
            </div>
          ) : (
            <ul className="divide-y divide-borders border-t border-borders -mx-4">
              {tokens.map((token) => (
                <li key={token.id} className="px-4 py-3 flex items-center gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[12px] text-text-main uppercase tracking-wider truncate">
                        {token.name}
                      </span>
                      <code className="font-mono text-[11px] text-muted">
                        {token.prefix}…
                      </code>
                    </div>
                    <div className="font-mono text-[10px] text-muted uppercase tracking-wider mt-0.5">
                      CREATED {formatUnix(token.created_at)} · LAST USED{' '}
                      {formatUnix(token.last_used_at)} · EXPIRES {formatUnix(token.expires_at)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRevoke(token.id)}
                    className="p-1.5 text-muted hover:text-primary transition-colors"
                    aria-label={`Revoke ${token.name}`}
                    title="Revoke"
                  >
                    <Trash width={14} height={14} strokeWidth={2} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Section>

        <p className="font-mono text-[10px] text-muted uppercase tracking-wider leading-relaxed">
          Send tokens as <code className="text-text-main">Authorization: Bearer rf_…</code>.
          Keep them on the device only; revoke a token if it leaks.
        </p>
      </div>
    </div>
  )
}
