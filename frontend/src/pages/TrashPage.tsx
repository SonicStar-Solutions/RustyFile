import { useCallback, useEffect, useState } from 'react'
import { Refresh, Trash, Undo } from 'iconoir-react'
import { api, ApiClientError } from '../api/client'
import { formatDate, formatSize } from '../lib/format'

interface TrashEntry {
  id: number
  original_path: string
  is_dir: boolean
  size_bytes: number | null
  trashed_at: number
}

function formatUnix(seconds: number): string {
  return formatDate(new Date(seconds * 1000).toISOString())
}

export default function TrashPage() {
  const [entries, setEntries] = useState<TrashEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setError(null)
    try {
      const res = await api.get<{ entries: TrashEntry[] }>('/api/trash')
      setEntries(res.entries)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load trash')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const handleRestore = useCallback(
    async (entry: TrashEntry, rename = false) => {
      setError(null)
      try {
        await api.post(`/api/trash/${entry.id}/restore${rename ? '?rename=true' : ''}`)
        setEntries((prev) => prev.filter((e) => e.id !== entry.id))
      } catch (err) {
        if (!rename && err instanceof ApiClientError && err.status === 409) {
          if (window.confirm('The original path already exists. Restore under a new name?')) {
            await handleRestore(entry, true)
          }
          return
        }
        setError(err instanceof Error ? err.message : 'Failed to restore')
      }
    },
    [],
  )

  const handlePurge = useCallback(async (entry: TrashEntry) => {
    if (!window.confirm(`Permanently delete "${entry.original_path}"? This cannot be undone.`)) {
      return
    }
    setError(null)
    try {
      await api.delete(`/api/trash/${entry.id}`)
      setEntries((prev) => prev.filter((e) => e.id !== entry.id))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete')
    }
  }, [])

  return (
    <div className="flex-1 overflow-y-auto p-5 md:p-8">
      <div className="max-w-4xl mx-auto space-y-4">
        <header className="flex items-center justify-between gap-3">
          <div>
            <h2 className="font-mono text-lg font-bold uppercase tracking-widest text-text-main">
              Trash
            </h2>
            <p className="font-mono text-[11px] text-muted uppercase tracking-wider mt-1">
              Deleted items are kept until the retention period expires
            </p>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="p-2 text-muted hover:text-primary transition-colors"
            aria-label="Refresh trash"
            title="Refresh"
          >
            <Refresh width={16} height={16} strokeWidth={2} />
          </button>
        </header>

        {error && (
          <div className="border border-borders bg-surface px-4 py-2.5 font-mono text-[12px] text-primary uppercase tracking-widest">
            [ ERROR: {error} ]
          </div>
        )}

        <div className="border border-borders bg-surface">
          {loading ? (
            <div className="px-4 py-6 font-mono text-[12px] text-muted uppercase tracking-widest">
              [ LOADING... ]
            </div>
          ) : entries.length === 0 ? (
            <div className="px-4 py-6 font-mono text-[12px] text-muted uppercase tracking-widest">
              [ TRASH IS EMPTY ]
            </div>
          ) : (
            <ul className="divide-y divide-borders">
              {entries.map((entry) => (
                <li key={entry.id} className="px-4 py-3 flex items-center gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="font-mono text-[13px] text-text-main truncate">
                      {entry.original_path}
                    </div>
                    <div className="font-mono text-[10px] text-muted uppercase tracking-wider mt-0.5">
                      {entry.is_dir ? 'DIR' : formatSize(entry.size_bytes ?? 0)} · DELETED{' '}
                      {formatUnix(entry.trashed_at)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRestore(entry)}
                    className="p-1.5 text-muted hover:text-primary transition-colors"
                    aria-label={`Restore ${entry.original_path}`}
                    title="Restore"
                  >
                    <Undo width={15} height={15} strokeWidth={2} />
                  </button>
                  <button
                    type="button"
                    onClick={() => void handlePurge(entry)}
                    className="p-1.5 text-muted hover:text-primary transition-colors"
                    aria-label={`Delete ${entry.original_path} permanently`}
                    title="Delete permanently"
                  >
                    <Trash width={15} height={15} strokeWidth={2} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
