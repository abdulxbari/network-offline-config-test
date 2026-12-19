/* Sample data shared by the admin preview screens (clients, collectors, integrations, licence). All fictional. */

export type ClientStatus = 'active' | 'onboarding' | 'archived'

export interface SampleClient {
  id: string
  name: string
  code: string
  assessments: number
  devices: number
  lastAssessment: string | null
  staff: string[]
  portalUsers: number
  status: ClientStatus
}

export const SAMPLE_STAFF = ['Amira Khan', 'Ben Morley', 'Chen Liu', 'Dana Okafor', 'Elliot Shaw']

export const SAMPLE_CLIENTS: SampleClient[] = [
  { id: 'c-north', name: 'Kestrel Freight (example)', code: 'NWL', assessments: 4, devices: 38, lastAssessment: '2026-12-12', staff: ['Amira Khan', 'Ben Morley'], portalUsers: 3, status: 'active' },
  { id: 'c-harbour', name: 'Harbour Lane Clinics', code: 'HLC', assessments: 2, devices: 21, lastAssessment: '2026-12-03', staff: ['Chen Liu'], portalUsers: 2, status: 'active' },
  { id: 'c-mill', name: 'Millbrook Council (example)', code: 'MBC', assessments: 6, devices: 64, lastAssessment: '2026-11-27', staff: ['Amira Khan', 'Dana Okafor', 'Elliot Shaw'], portalUsers: 5, status: 'active' },
  { id: 'c-orchid', name: 'Orchid Street Retail', code: 'OSR', assessments: 1, devices: 9, lastAssessment: null, staff: ['Ben Morley'], portalUsers: 0, status: 'onboarding' },
  { id: 'c-quarry', name: 'Quarry Hill Engineering', code: 'QHE', assessments: 3, devices: 17, lastAssessment: '2026-08-14', staff: ['Chen Liu'], portalUsers: 1, status: 'archived' },
]

export const SAMPLE_ASSESSMENTS = ['Q4 2026 perimeter review', 'Data centre core switches', 'Branch office routers', 'Annual PCI scope check']

export const fmtDay = (iso: string) => new Date(`${iso.length === 10 ? `${iso}T12:00:00` : iso}`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
export const fmtDateTime = (iso: string) => new Date(iso).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
