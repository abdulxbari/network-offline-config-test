// ABH2 brand icons, one-colour versions (Brand-Identity-Project/05-Visual-System/Iconography/one-colour).
// 24 px grid, 2 px line, square ends, sharp corners. One colour in product menus, per the brand book.
import type { SVGProps } from 'react'

const PATHS = {
  chart: ['M3 3v18h18M8 17v-4M13 17V9', 'M18 17V5'],
  record: ['M4 3h16v18H4zM8 8h8M8 12h8', 'M8 16h3'],
  download: ['M12 3v11M7 10l5 5 5-5', 'M4 20h16'],
  server: ['M3 4h18v6H3zM3 14h18v6H3z', 'M7 7h2M7 17h2'],
  warning: ['M12 3l9.500 18h-19z', 'M12 10v4M12 17v1'],
  network: ['M9 3h6v5H9zM3 16h5v5H3zM12 8v4M5.500 16v-4h13v4', 'M16 16h5v5h-5z'],
  verify: ['M12 3l8 3v6c0 4.5-3.2 7.4-8 9.2C7.2 19.400 4 16.5 4 12V6z', 'M8.5 12l2.5 2.500 4.500-5'],
  document: ['M13 3H5v18h14V9z', 'M9 16h6'],
  settings: ['M3 7h7M16 7h5M3 17h3M12 17h9M10 4h6v6h-6z', 'M6 14h6v6H6z'],
  menu: ['M3 6h18M3 12h18', 'M3 18h10'],
  people: ['M5 7a3 3 0 1 0 6 0a3 3 0 1 0 -6 0zM3 20v-6h10v6', 'M15.5 4.2a3 3 0 0 1 0 5.6M17 14h4v6'],
  map: ['M3 4h5v5H3zM16 4h5v5h-5zM9.5 15h5v5h-5zM8 6.5h8M5.5 9v3.500h6.500V15', 'M18.5 9v3.500H12'],
  diff: ['M7 3v12M3 7h8M4 19h6', 'M14 3h7v18h-7zM17 9h1'],
  target: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8', 'M12 11v2'],
  wrench: ['M14 4a5 5 0 0 0 4.500 7.200L20 10V4h-6zM14 10L4 20', 'M3 21l1-1'],
  layers: ['M12 3l9 5-9 5-9-5zM3 13l9 5 9-5', 'M3 17l9 5 9-5'],
  code: ['M8 7l-5 5 5 5M16 7l5 5-5 5', 'M13 5l-2 14'],
  book: ['M4 4h7v16H4zM13 4h7v16h-7z', 'M7 8h1M16 8h1'],
  chip: ['M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4', 'M17 14h4'],
  plug: ['M8 3v5M16 3v5M5 8h14v4a7 7 0 0 1-14 0z', 'M12 19v3'],
  clock: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 7v5l3.500 3.500', 'M12 12h0'],
  key: ['M8 9a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM11 12h10M18 12v4', 'M21 12v3'],
  building: ['M4 21V3h11v18M15 9h5v12M8 7h3M8 11h3M8 15h3', 'M2 21h20'],
  spark: ['M12 3v5M12 16v5M3 12h5M16 12h5', 'M8 8l8 8M16 8l-8 8'],
  refresh: ['M20 11a8 8 0 0 0-14.500-4.500L4 8M4 3v5h5M4 13a8 8 0 0 0 14.500 4.500L20 16', 'M20 21v-5h-5'],
} as const

export type BrandIconName = keyof typeof PATHS

export function BrandIcon({ name, size = 24, ...props }: { name: BrandIconName; size?: number } & SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width={size} height={size} aria-hidden {...props}>
      <g fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="square" strokeMiterlimit={10}>
        {PATHS[name].map((d) => (
          <path key={d} d={d} />
        ))}
      </g>
    </svg>
  )
}
