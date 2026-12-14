import { useCallback, useEffect, useState } from 'react'
import { Copy, Plus, Trash } from 'iconoir-react'
import { api } from '../api/client'
import { formatDate } from '../lib/format'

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

function formatUnix(seconds: number | null): string {
  if (seconds === null) return 'NEVER'
  if (seconds * 1000 <= Date.now()) return 'EXPIRED'
  return formatDate(new Date(seconds * 1000).toISOString())
}

export default function SettingsPage() {
  const [tokens, setTokens] = useState<ApiToken[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<CreatedApiToken | null>(null)
  const [copied, setCopied] = useState(false)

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

  return (
    <div className="flex-1 overflow-y-auto p-5 md:p-8">
      <div className="max-w-3xl mx-auto space-y-6">
        <header>
          <h2 className="font-mono text-lg font-bold uppercase tracking-widest text-text-main">
            Settings
          </h2>
          <p className="font-mono text-[11px] text-muted uppercase tracking-wider mt-1">
            API access for mobile and third-party clients
          </p>
        </header>

        {error && (
          <div className="border border-borders bg-surface px-4 py-2.5 font-mono text-[12px] text-primary uppercase tracking-widest">
            [ ERROR: {error} ]
          </div>
        )}

        <section className="border border-borders bg-surface">
          <div className="px-4 py-3 border-b border-borders flex items-center justify-between gap-3">
            <span className="font-mono text-[12px] uppercase tracking-widest text-text-main">
              API Tokens
            </span>
            <span className="font-mono text-[11px] text-muted uppercase tracking-wider">
              {tokens.length} ACTIVE
            </span>
          </div>

          <div className="p-4 flex flex-col sm:flex-row gap-2">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void handleCreate()
              }}
              placeholder="TOKEN NAME (E.G. PHONE)"
              maxLength={100}
              className="flex-1 h-10 px-3 bg-background border border-borders font-mono text-[12px] uppercase tracking-wider text-text-main placeholder:text-muted/60 focus:outline-none focus:border-primary"
            />
            <button
              type="button"
              onClick={() => void handleCreate()}
              disabled={creating}
              className="h-10 px-4 border border-borders font-mono text-[12px] uppercase tracking-widest text-text-main hover:border-primary hover:text-primary transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
            >
              <Plus width={14} height={14} strokeWidth={2} />
              {creating ? 'CREATING...' : 'CREATE'}
            </button>
          </div>

          {created && (
            <div className="mx-4 mb-4 border border-primary/40 bg-primary/5 p-3 space-y-2">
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
            <div className="px-4 py-6 font-mono text-[12px] text-muted uppercase tracking-widest">
              [ LOADING... ]
            </div>
          ) : tokens.length === 0 ? (
            <div className="px-4 py-6 font-mono text-[12px] text-muted uppercase tracking-widest">
              [ NO API TOKENS ]
            </div>
          ) : (
            <ul className="divide-y divide-borders border-t border-borders">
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
        </section>

        <p className="font-mono text-[10px] text-muted uppercase tracking-wider leading-relaxed">
          Send tokens as <code className="text-text-main">Authorization: Bearer rf_…</code>.
          Keep them on the device only; revoke a token if it leaks.
        </p>
      </div>
    </div>
  )
}
