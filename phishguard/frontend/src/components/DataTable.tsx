import { useMemo, useState, type ReactNode } from 'react'
import './DataTable.css'

export interface Column<T> {
  key: string
  header: string
  render?: (row: T) => ReactNode
  value?: (row: T) => string | number | null | undefined
  sortable?: boolean
  className?: string
  width?: string
}

interface Props<T> {
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T) => string
  searchable?: boolean
  searchText?: (row: T) => string
  pageSize?: number
  emptyTitle?: string
  emptyHint?: string
  loading?: boolean
  onRowClick?: (row: T) => void
  selectedKey?: string | null
  toolbar?: ReactNode
}

type SortDir = 'asc' | 'desc'

export default function DataTable<T>({
  columns, rows, rowKey, searchable = true, searchText,
  pageSize = 25, emptyTitle = 'No records', emptyHint,
  loading = false, onRowClick, selectedKey, toolbar,
}: Props<T>) {
  const [query, setQuery] = useState('')
  const [sortKey, setSortKey] = useState<string | null>(null)
  const [sortDir, setSortDir] = useState<SortDir>('asc')
  const [page, setPage] = useState(0)

  const filtered = useMemo(() => {
    let out = rows
    if (searchable && query.trim() && searchText) {
      const q = query.trim().toLowerCase()
      out = out.filter(r => searchText(r).toLowerCase().includes(q))
    }
    if (sortKey) {
      const col = columns.find(c => c.key === sortKey)
      const get = col?.value ?? (() => '')
      out = [...out].sort((a, b) => {
        const va = get(a); const vb = get(b)
        const cmp = typeof va === 'number' && typeof vb === 'number'
          ? va - vb
          : String(va ?? '').localeCompare(String(vb ?? ''))
        return sortDir === 'asc' ? cmp : -cmp
      })
    }
    return out
  }, [rows, query, sortKey, sortDir, columns, searchable, searchText])

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize))
  const safePage = Math.min(page, pageCount - 1)
  const pageRows = filtered.slice(safePage * pageSize, (safePage + 1) * pageSize)

  const toggleSort = (key: string) => {
    if (sortKey === key) setSortDir(d => (d === 'asc' ? 'desc' : 'asc'))
    else { setSortKey(key); setSortDir('asc') }
    setPage(0)
  }

  if (loading) {
    return (
      <div className="dt" aria-busy="true">
        {[0, 1, 2, 3].map(i => <div key={i} className="pg-skeleton dt__skeleton" />)}
      </div>
    )
  }

  return (
    <div className="dt">
      {(searchable || toolbar) && (
        <div className="dt__toolbar">
          {searchable && (
            <div className="dt__search">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                <circle cx="11" cy="11" r="7" /><path d="m21 21-4.3-4.3" />
              </svg>
              <input
                className="pg-input dt__search-input"
                placeholder="Filter…"
                value={query}
                onChange={e => { setQuery(e.target.value); setPage(0) }}
                aria-label="Filter table rows"
              />
              {query && (
                <button className="dt__search-clear" onClick={() => setQuery('')} aria-label="Clear filter">×</button>
              )}
            </div>
          )}
          {toolbar}
          <span className="dt__count">{filtered.length} of {rows.length}</span>
        </div>
      )}

      <div className="dt__scroll">
        <table className="pg-table dt__table">
          <thead>
            <tr>
              {columns.map(c => (
                <th key={c.key}
                    className={c.sortable === false ? '' : 'dt__th--sortable'}
                    style={c.width ? { width: c.width } : undefined}
                    aria-sort={sortKey === c.key ? (sortDir === 'asc' ? 'ascending' : 'descending') : undefined}>
                  {c.sortable === false ? c.header : (
                    <button type="button" className="dt__sort-btn" onClick={() => toggleSort(c.key)}>
                      {c.header}
                      <span className={`dt__sort-icon ${sortKey === c.key ? 'dt__sort-icon--active' : ''}`} aria-hidden="true">
                        {sortKey === c.key ? (sortDir === 'asc' ? '▲' : '▼') : '⇅'}
                      </span>
                    </button>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {pageRows.map(row => {
              const key = rowKey(row)
              return (
                <tr key={key}
                    className={`${onRowClick ? 'dt__row--clickable' : ''} ${selectedKey === key ? 'dt__row--selected' : ''}`}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    tabIndex={onRowClick ? 0 : undefined}
                    onKeyDown={onRowClick ? e => { if (e.key === 'Enter') onRowClick(row) } : undefined}>
                  {columns.map(c => (
                    <td key={c.key} className={c.className}>{c.render ? c.render(row) : String(c.value?.(row) ?? '—')}</td>
                  ))}
                </tr>
              )
            })}
            {pageRows.length === 0 && (
              <tr><td colSpan={columns.length}>
                <div className="pg-empty">
                  <div className="pg-empty__icon">◌</div>
                  <div className="pg-empty__title">{emptyTitle}</div>
                  {emptyHint && <div className="pg-empty__hint">{emptyHint}</div>}
                </div>
              </td></tr>
            )}
          </tbody>
        </table>
      </div>

      {pageCount > 1 && (
        <div className="dt__pager">
          <button className="pg-btn pg-btn--ghost" disabled={safePage === 0} onClick={() => setPage(safePage - 1)}>← Prev</button>
          <span className="dt__pager-info">Page {safePage + 1} / {pageCount}</span>
          <button className="pg-btn pg-btn--ghost" disabled={safePage >= pageCount - 1} onClick={() => setPage(safePage + 1)}>Next →</button>
        </div>
      )}
    </div>
  )
}
