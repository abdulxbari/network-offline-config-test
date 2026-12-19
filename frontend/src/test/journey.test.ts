import { describe, expect, it } from 'vitest'
import type { Assessment } from '../api/types'
import { nextAction, reachable, resumeStep } from '../lib/journey'
import { REPORT_TEMPLATES, TEMPLATE_BY_ID } from '../lib/reportTemplates'

const base: Assessment = {
  id: 'asm-1', name: 'Q1', client: 'Acme', createdAt: '2026-12-19', status: 'draft', deviceCount: 0, openFindings: 0, criticalHigh: 0,
  compliancePct: 0, environment: [], frameworks: ['cis', 'pci'], files: 0, hasClientLogo: false, lastRun: null, lastCompleteRun: null, needsRun: false,
}
const run = (status: 'queued' | 'running' | 'done' | 'failed' | 'cancelled') => ({ id: 'r', status, progress: 50, startedAt: null, finishedAt: null })

describe('assessment journey', () => {
  it('starts at upload until a device can be read', () => {
    expect(resumeStep(base)).toBe('upload')
    expect(nextAction({ ...base, files: 2 }).text).toMatch(/could be read/)
    expect(reachable(base)).toMatchObject({ environment: true, upload: true, frameworks: false, run: false, report: false })
  })
  it('asks for frameworks before the first run', () => {
    const a = { ...base, files: 1, deviceCount: 1, needsRun: true }
    expect(resumeStep(a)).toBe('frameworks')
    expect(reachable(a).frameworks).toBe(true)
  })
  it('follows a running run, then lands on the report', () => {
    expect(resumeStep({ ...base, deviceCount: 1, files: 1, lastRun: run('running') })).toBe('run')
    const done = { ...base, deviceCount: 1, files: 1, lastRun: run('done'), lastCompleteRun: run('done') }
    expect(resumeStep(done)).toBe('report')
    expect(reachable(done).report).toBe(true)
  })
  it('keeps earlier results reachable after a failed or cancelled re-run', () => {
    for (const s of ['failed', 'cancelled'] as const) {
      const a = { ...base, deviceCount: 1, files: 1, lastRun: run(s), lastCompleteRun: run('done') }
      expect(resumeStep(a)).toBe('report')
      expect(nextAction(a).cta).toBe('Run again')
    }
  })
  it('says results are out of date when configs changed', () => {
    const a = { ...base, deviceCount: 2, files: 2, lastRun: run('done'), lastCompleteRun: run('done'), needsRun: true }
    expect(resumeStep(a)).toBe('run')
    expect(nextAction(a).text).toMatch(/out of date/)
  })
})

describe('report templates', () => {
  it('lists every template the server produces, once', () => {
    expect(REPORT_TEMPLATES.map((t) => t.id).sort()).toEqual(['changes', 'compliance', 'device', 'executive', 'remediation', 'technical'])
    for (const t of REPORT_TEMPLATES) expect(TEMPLATE_BY_ID[t.id].contents.length).toBeGreaterThan(2)
  })
})
