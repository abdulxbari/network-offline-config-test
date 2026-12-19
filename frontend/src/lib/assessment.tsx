import { createContext, useContext, useState, type ReactNode } from 'react'

interface Ctx {
  assessmentId: string
  setAssessmentId: (id: string) => void
}
const AssessmentContext = createContext<Ctx | null>(null)
const KEY = 'abh2.assessment'

export function AssessmentProvider({ children }: { children: ReactNode }) {
  const [assessmentId, set] = useState(() => localStorage.getItem(KEY) || 'asm-acme-2026-12')
  const setAssessmentId = (id: string) => {
    localStorage.setItem(KEY, id)
    set(id)
  }
  return <AssessmentContext.Provider value={{ assessmentId, setAssessmentId }}>{children}</AssessmentContext.Provider>
}

export function useAssessment() {
  const c = useContext(AssessmentContext)
  if (!c) throw new Error('useAssessment must be inside AssessmentProvider')
  return c
}
