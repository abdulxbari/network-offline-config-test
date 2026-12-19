import { useState } from 'react'
import { SAMPLE_CLIENTS } from '../preview/admin'

/** Header client picker (multi-client mode). Preview: sample clients, selection is kept on screen only. */
export function ClientSwitcher() {
  const [client, setClient] = useState('all')
  return (
    <label className="hidden min-w-0 shrink-0 items-center gap-2 xl:flex">
      <span className="text-xs font-medium text-muted">Client</span>
      <select
        value={client}
        onChange={(e) => setClient(e.target.value)}
        className="h-9 max-w-[180px] min-w-0 truncate border border-border-strong bg-surface px-2 text-sm font-medium text-fg"
        aria-label="Current client (preview)"
      >
        <option value="all">All clients</option>
        {SAMPLE_CLIENTS.filter((c) => c.status !== 'archived').map((c) => (
          <option key={c.id} value={c.id}>
            {c.name}
          </option>
        ))}
      </select>
    </label>
  )
}
