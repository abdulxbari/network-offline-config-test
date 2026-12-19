import clsx from 'clsx'
import { Check, Download, ExternalLink, FileDown, Loader2, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { approveReport, deleteReport, generateReportInBackground, listDevices, generateReport, getAssessment, getBranding, getReportPreview, listReports, nextReportVersion, reportPreviewUrl, reviewReport, type GeneratedReport, listFrameworkCatalog } from '../api/client'
import { LogoField } from '../components/LogoField'
import { SEVERITIES, type ReportOptions, type Severity } from '../api/types'
import { Button, Card, ErrorState, PageHeader, SEV_LABEL, Skeleton } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { fmtBytes, fmtDate } from '../lib/format'
import { fwShort } from '../lib/journey'
import { REPORT_TEMPLATES, TEMPLATE_BY_ID } from '../lib/reportTemplates'
import { useAsync } from '../lib/useAsync'

const field = 'h-9 w-full border border-border-strong bg-surface px-2.5 text-sm text-fg'

const PAGE_PX = 860 // the report's A4 layout width on screen

/** Shows the document at its real page width, scaled down to fit the column, like a document viewer. */
function PageFrame({ html, title, dim }: { html: string; title: string; dim: boolean }) {
  const box = useRef<HTMLDivElement>(null)
  const [scale, setScale] = useState(1)
  useEffect(() => {
    const el = box.current
    if (!el) return
    const ro = new ResizeObserver(() => setScale(Math.min(1, el.clientWidth / PAGE_PX)))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  const height = Math.max(640, window.innerHeight - 190)
  return (
    <div ref={box} className={clsx('overflow-hidden border border-border bg-white transition-opacity', dim && 'opacity-60')} style={{ height }}>
      <iframe
        srcDoc={html}
        title={title}
        // No scripts, forms or pop-ups; same origin only so every browser renders it (the report contains no script).
        sandbox="allow-same-origin"
        style={{ width: PAGE_PX, height: height / scale, transform: `scale(${scale})`, transformOrigin: '0 0', border: 0 }}
      />
    </div>
  )
}

/** Waits until the options stop changing, so the preview isn't rebuilt on every keystroke. */
function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms)
    return () => window.clearTimeout(t)
  }, [value, ms])
  return v
}

export default function Reports() {
  const { assessmentId } = useAssessment()
  const { can } = useAuth()
  const assessment = useAsync(() => getAssessment(assessmentId), [assessmentId])
  const history = useAsync(() => listReports(assessmentId), [assessmentId])
  const branding = useAsync(() => getBranding(), [])
  const devices = useAsync(() => listDevices(assessmentId), [assessmentId])
  const frameworkList = useAsync(() => listFrameworkCatalog(), [])
  const { user } = useAuth()
  const a = assessment.data

  const [opts, setOpts] = useState<ReportOptions>(() => ({
    type: 'technical',
    frameworks: ['cis', 'pci', 'nist', 'iso'],
    minSeverity: 'low',
    includeRemediation: true,
    includeEvidence: true,
    clientName: '',
    preparedBy: '',
    classification: 'Confidential',
    version: '',
    reviewedBy: '',
    approvedBy: '',
  }))
  // Default to the frameworks chosen for the assessment.
  const [fwFor, setFwFor] = useState<string>()
  if (a && fwFor !== a.id) {
    setFwFor(a.id)
    setOpts((o) => ({ ...o, frameworks: a.frameworks }))
  }
  const nextVer = useAsync(() => nextReportVersion(assessmentId, opts.type), [assessmentId, opts.type, history.data?.length])
  const up = <K extends keyof ReportOptions>(k: K, v: ReportOptions[K]) => setOpts((o) => ({ ...o, [k]: v }))
  const [busy, setBusy] = useState<string>()
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  // The preview is the server's own HTML rendering, fetched and shown in a sandboxed frame (no scripts, no requests).
  const settled = useDebounced(opts, 700)
  const previewHtml = useAsync(() => getReportPreview(assessmentId, settled), [assessmentId, settled])
  const loadingPreview = previewHtml.loading
  const preview = reportPreviewUrl(assessmentId, settled)

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn()
      setMsg({ ok: true, text: ok })
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message })
    }
    history.reload()
  }
  const t = TEMPLATE_BY_ID[opts.type]
  const usesSeverity = opts.type !== 'compliance'
  const noDevices = a && a.deviceCount === 0

  const exportAs = async (format: GeneratedReport['format']) => {
    setBusy(format)
    setMsg(undefined)
    try {
      const r = format === 'pdf' || format === 'docx' ? await generateReportInBackground(assessmentId, opts, format, (s) => setMsg({ ok: true, text: `Generating… ${s} s` })) : await generateReport(assessmentId, opts, format)
      const el = document.createElement('a')
      el.href = r.downloadUrl
      el.download = r.fileName
      document.body.appendChild(el)
      el.click()
      el.remove()
      setMsg({ ok: true, text: `${r.fileName} (${fmtBytes(r.size)}) is ready. The download has started.` })
      history.reload()
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message })
    } finally {
      setBusy(undefined)
    }
  }

  return (
    <>
      <PageHeader
        title="Reports"
        description="Audit-grade reports generated on this server from the assessment's results. Choose a template, set the document details, and preview the exact document before you export it."
      />

      <section aria-labelledby="tpl-h" className="mb-6">
        <h2 id="tpl-h" className="type-caption mb-2 text-muted">
          1 · Template
        </h2>
        <div role="radiogroup" aria-label="Report template" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {REPORT_TEMPLATES.map((tp) => {
            const on = opts.type === tp.id
            return (
              <label key={tp.id} className={clsx('relative flex cursor-pointer flex-col border bg-surface p-4 transition-colors', on ? 'border-primary shadow-[inset_0_0_0_1px_var(--primary)]' : 'border-border hover:border-border-strong')}>
                <input type="radio" name="template" className="peer sr-only" checked={on} onChange={() => up('type', tp.id)} aria-label={tp.name} />
                <span className="flex items-start justify-between gap-2">
                  <span className="text-[15px] font-bold text-fg">{tp.name}</span>
                  <span className={clsx('grid h-[18px] w-[18px] shrink-0 place-items-center rounded-full border peer-focus-visible:outline-2 peer-focus-visible:outline-accent', on ? 'border-primary bg-primary text-primary-fg' : 'border-border-strong')} aria-hidden>
                    {on && <Check size={12} strokeWidth={3} />}
                  </span>
                </span>
                <span className="mt-0.5 text-xs text-muted">Audience: {tp.audience}</span>
                <span className="mt-2 text-sm text-fg">{tp.purpose}</span>
              </label>
            )
          })}
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-[320px_minmax(0,1fr)]">
        <div className="space-y-4 lg:sticky lg:top-4 lg:self-start">
          <Card title="2 · Content">
            <fieldset className="mb-4 space-y-1.5">
              <legend className="mb-1.5 text-xs font-semibold text-muted">Frameworks</legend>
              {(frameworkList.data?.map((f) => f.id) ?? ['cis', 'pci', 'nist', 'iso']).map((id) => (
                <label key={id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="accent-[var(--fg)]" checked={opts.frameworks.includes(id)} onChange={(e) => up('frameworks', e.target.checked ? [...opts.frameworks, id] : opts.frameworks.filter((x) => x !== id))} />
                  {fwShort(id, Object.fromEntries((frameworkList.data ?? []).map((f) => [f.id, f.name])))}
                  {a && !a.frameworks.includes(id) && <span className="text-xs text-muted">(not chosen for this assessment)</span>}
                </label>
              ))}
              {!opts.frameworks.length && <p className="text-xs text-fail">Choose at least one framework.</p>}
            </fieldset>
            {usesSeverity && (
              <label className="mb-4 block">
                <span className="mb-1 block text-xs font-semibold text-muted">Include findings of</span>
                <select value={opts.minSeverity} onChange={(e) => up('minSeverity', e.target.value as Severity)} className={field}>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {SEV_LABEL[s]} severity and above
                    </option>
                  ))}
                </select>
              </label>
            )}
            {opts.type === 'device' && devices.data && (
              <fieldset className="mb-4">
                <legend className="mb-1.5 text-xs font-semibold text-muted">Devices (none ticked: all {devices.data.length})</legend>
                <div className="max-h-48 space-y-1.5 overflow-y-auto">
                  {devices.data.map((d) => (
                    <label key={d.id} className="flex items-center gap-2 text-sm">
                      <input type="checkbox" className="accent-[var(--fg)]" checked={(opts.deviceIds ?? []).includes(d.id)} onChange={(e) => up('deviceIds', e.target.checked ? [...(opts.deviceIds ?? []), d.id] : (opts.deviceIds ?? []).filter((x) => x !== d.id))} />
                      <span className="truncate">{d.hostname}</span>
                    </label>
                  ))}
                </div>
              </fieldset>
            )}
            {(opts.type === 'technical' || opts.type === 'device') && (
              <fieldset className="space-y-1.5">
                <legend className="mb-1.5 text-xs font-semibold text-muted">Finding detail</legend>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="accent-[var(--fg)]" checked={opts.includeEvidence} onChange={(e) => up('includeEvidence', e.target.checked)} /> Configuration evidence
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="accent-[var(--fg)]" checked={opts.includeRemediation} onChange={(e) => up('includeRemediation', e.target.checked)} /> Remediation commands
                </label>
              </fieldset>
            )}
          </Card>

          <Card title="3 · Document control">
            <div className="space-y-3">
              <label className="block">
                <span className="mb-1 block text-xs font-semibold text-muted">Client name on cover</span>
                <input value={opts.clientName} placeholder={a?.client} onChange={(e) => up('clientName', e.target.value)} className={field} />
              </label>
              <label className="block">
                <span className="mb-1 block text-xs font-semibold text-muted">Prepared by (organisation)</span>
                <input value={opts.preparedBy} placeholder={branding.data?.organisation} onChange={(e) => up('preparedBy', e.target.value)} className={field} />
              </label>
              {a && <LogoField label="Client logo" target={{ assessmentId: a.id }} has={a.hasClientLogo} canEdit={can('auditor')} onChange={() => (assessment.reload(), previewHtml.reload())} />}
              <div className="grid grid-cols-2 gap-2">
                <label className="block">
                  <span className="mb-1 block text-xs font-semibold text-muted">Version</span>
                  <input value={opts.version} placeholder={nextVer.data ? `${nextVer.data.version} (automatic)` : 'Automatic'} onChange={(e) => up('version', e.target.value)} className={field} />
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-semibold text-muted">Classification</span>
                  <select value={opts.classification} onChange={(e) => up('classification', e.target.value as ReportOptions['classification'])} className={field}>
                    <option>Confidential</option>
                    <option>Restricted</option>
                    <option>Internal</option>
                  </select>
                </label>
              </div>
              <p className="text-xs text-muted">
                New reports are drafts (0.1, 0.2…) marked “Draft · not for issue”. A colleague reviews them and an admin approves them in <b>Generated reports</b> below; approval issues version 1.0 and records both in the document's approval table and version history.
              </p>
            </div>
          </Card>

          <Card title="4 · Export">
            {can('auditor') ? (
              <>
                <Button variant="primary" className="w-full" disabled={!!busy || !opts.frameworks.length || !!noDevices} onClick={() => exportAs('pdf')}>
                  {busy === 'pdf' ? <Loader2 size={15} className="animate-spin" aria-hidden /> : <FileDown size={15} aria-hidden />} {busy === 'pdf' ? 'Generating PDF…' : 'Download PDF'}
                </Button>
                <a href={reportPreviewUrl(assessmentId, opts).replace('format=html', 'format=pdf')} target="_blank" rel="noopener" className="mt-2 flex h-9 w-full items-center justify-center gap-1.5 border border-border-strong text-sm font-semibold text-fg hover:bg-surface-2">
                  <ExternalLink size={14} aria-hidden /> Preview the PDF
                </a>
                <div className="mt-2 grid grid-cols-2 gap-2">
                  {(
                    [
                      ['docx', 'Word'],
                      ['html', 'HTML'],
                      ['csv', t.csv],
                      ['json', 'JSON'],
                    ] as const
                  ).map(([f, label]) => (
                    <Button key={f} size="sm" disabled={!!busy || !opts.frameworks.length || !!noDevices} onClick={() => exportAs(f)}>
                      {busy === f ? <Loader2 size={13} className="animate-spin" aria-hidden /> : null} {label}
                    </Button>
                  ))}
                </div>
                {msg && (
                  <p role="status" className={clsx('mt-3 text-xs', msg.ok ? 'text-fg' : 'text-fail')}>
                    {msg.text}
                  </p>
                )}
              </>
            ) : (
              <p className="text-sm text-muted">Viewers can preview reports. Ask an auditor to export them.</p>
            )}
            <p className="mt-3 text-xs text-muted">Generated on this server, offline. Every export is recorded in the audit log.</p>
          </Card>
        </div>

        <section aria-labelledby="pv-h" className="min-w-0">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h2 id="pv-h" className="type-caption text-muted">
              Preview · {t.name}
            </h2>
            <span className="flex items-center gap-3 text-xs text-muted">
              {loadingPreview && (
                <span className="inline-flex items-center gap-1">
                  <Loader2 size={13} className="animate-spin" aria-hidden /> Building preview…
                </span>
              )}
              <a href={preview} target="_blank" rel="noopener" className="inline-flex items-center gap-1 font-semibold text-fg hover:underline">
                <ExternalLink size={13} aria-hidden /> Open in new tab
              </a>
            </span>
          </div>
          <div className="mb-3 border border-border bg-surface px-4 py-3 text-xs text-muted">
            <span className="font-semibold text-fg">Contains: </span>
            {t.contents.join(' · ')}
          </div>
          {noDevices ? (
            <div className="border border-border bg-surface p-10 text-sm text-muted">Upload configs and run the assessment to build a report.</div>
          ) : previewHtml.error ? (
            <ErrorState error={previewHtml.error} onRetry={previewHtml.reload} />
          ) : previewHtml.data === undefined ? (
            <Skeleton className="h-[calc(100vh-12rem)] min-h-[640px]" />
          ) : (
            <PageFrame html={previewHtml.data} title={`${t.name} preview`} dim={loadingPreview} />
          )}
          <p className="mt-2 text-xs text-muted">The preview is the HTML version of the document. The PDF adds page headers, footers and page numbers in the contents.</p>
        </section>
      </div>

      <Card title="Generated reports" className="mt-6" bodyClassName="p-0">
        <p className="border-b border-border px-5 py-2.5 text-xs text-muted">Authors can't review or approve their own reports. Reviews need an auditor; approvals need an admin.</p>
        {!history.data?.length ? (
          <p className="px-5 py-4 text-sm text-muted">{history.loading ? 'Loading…' : 'No reports yet for this assessment.'}</p>
        ) : (
          <ul className="divide-y divide-border">
            {history.data.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3 text-sm">
                <span className="w-12 shrink-0 font-mono text-xs text-muted uppercase">{r.format}</span>
                <span className={clsx('w-24 shrink-0 text-xs font-semibold', r.state === 'approved' ? 'text-ok' : r.state === 'reviewed' ? 'text-fg' : 'text-muted')}>
                  {r.state === 'approved' ? 'Approved' : r.state === 'reviewed' ? 'Reviewed' : 'Draft'}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-fg" title={r.fileName}>
                    {r.fileName}
                  </span>
                  <span className="text-xs text-muted">
                    {TEMPLATE_BY_ID[r.type]?.name ?? r.type} · v{r.version} · {fmtBytes(r.size)} · {r.createdBy ?? 'Unknown'} · {fmtDate(r.createdAt)}
                    {r.reviewedBy && ` · reviewed by ${r.reviewedBy}`}
                    {r.approvedBy && ` · approved by ${r.approvedBy}`}
                  </span>
                </span>
                {(r.format === 'pdf' || r.format === 'html') && (
                  <a href={`${r.downloadUrl}?inline=true`} target="_blank" rel="noopener" className="link inline-flex items-center gap-1 text-sm">
                    <ExternalLink size={14} aria-hidden /> View
                  </a>
                )}
                {r.state === 'draft' && can('auditor') && r.createdById !== user?.id && ['pdf', 'docx', 'html'].includes(r.format) && (
                  <button className="link text-sm" onClick={() => act(() => reviewReport(r.id), 'Review recorded.')}>
                    Mark reviewed
                  </button>
                )}
                {r.state !== 'approved' && can('admin') && r.createdById !== user?.id && ['pdf', 'docx', 'html'].includes(r.format) && (
                  <button className="link text-sm font-semibold" onClick={() => act(() => approveReport(r.id), 'Approved and issued as the next major version.')}>
                    Approve
                  </button>
                )}
                <a href={r.downloadUrl} download={r.fileName} className="link inline-flex items-center gap-1 text-sm">
                  <Download size={14} aria-hidden /> Download
                </a>
                {can(r.state === 'approved' ? 'admin' : 'auditor') && (
                  <button
                    onClick={() => act(() => deleteReport(r.id), 'Report deleted.')}
                    className="p-1 text-muted hover:text-fail"
                    aria-label={`Delete ${r.fileName}`}
                    title="Delete report"
                  >
                    <Trash2 size={15} />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  )
}
