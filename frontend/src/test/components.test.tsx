import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as client from '../api/client'
import type { Assessment } from '../api/types'
import { JourneyBanner } from '../components/JourneyBanner'
import { SeverityBadge, SeverityStack } from '../components/ui'
import { AssessmentProvider } from '../lib/assessment'

afterEach(cleanup)

const a: Assessment = {
  id: 'asm-1', name: 'Q1', client: 'Acme', createdAt: '2026-12-19', status: 'in_progress', deviceCount: 3, openFindings: 10, criticalHigh: 2,
  compliancePct: 40, environment: [], frameworks: ['pci'], files: 3, hasClientLogo: false,
  lastRun: { id: 'r', status: 'done', progress: 100, startedAt: null, finishedAt: null },
  lastCompleteRun: { id: 'r', status: 'done', progress: 100, startedAt: null, finishedAt: null }, needsRun: true,
}

describe('JourneyBanner', () => {
  it('tells the user results are out of date and links to the run step', async () => {
    vi.spyOn(client, 'getAssessment').mockResolvedValue(a)
    localStorage.setItem('abh2.assessment', 'asm-1')
    render(<AssessmentProvider><MemoryRouter><JourneyBanner compact /></MemoryRouter></AssessmentProvider>)
    await waitFor(() => expect(screen.getByText(/out of date/)).toBeTruthy())
    expect(screen.getByRole('link', { name: /Run assessment again/ }).getAttribute('href')).toBe('/assess/asm-1/run')
  })
  it('is hidden on result pages when everything is up to date', async () => {
    vi.spyOn(client, 'getAssessment').mockResolvedValue({ ...a, needsRun: false })
    const { container } = render(<AssessmentProvider><MemoryRouter><JourneyBanner compact /></MemoryRouter></AssessmentProvider>)
    await waitFor(() => expect(client.getAssessment).toHaveBeenCalled())
    await new Promise((r) => setTimeout(r, 0))
    expect(container.textContent).toBe('')
  })
})

describe('severity display', () => {
  it('never relies on colour alone', () => {
    render(<><SeverityBadge severity="critical" /><SeverityStack counts={{ critical: 2, high: 1, medium: 0, low: 0, info: 0 }} /></>)
    expect(screen.getByText('Critical')).toBeTruthy()
    expect(screen.getByRole('img').getAttribute('aria-label')).toBe('2 critical, 1 high')
  })
})
