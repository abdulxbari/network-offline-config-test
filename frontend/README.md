# ABH2 Offline Network Test Tool: web app

React 19 + TypeScript + Vite + Tailwind CSS v4. Runs fully offline: fonts and logos are self-hosted, nothing loads from a CDN.

```bash
npm install
npm run dev      # http://localhost:5173 — /api is proxied to the API on 127.0.0.1:8021
npm test         # Vitest (journey logic and components)
npm run lint     # oxlint
npm run build    # type-check and production build in dist/ (served by the API in production)
```

## Structure

| Path | What it is |
|---|---|
| `src/api/types.ts` | Types for everything the API returns |
| `src/api/client.ts` | The only place screens call the API (one function per endpoint) |
| `src/pages/` | One file per screen; `pages/wizard/` is the guided assessment, `pages/admin/` the administration screens |
| `src/components/ui` | Shared components: buttons, badges, cards, tables, drawer, tabs, loading/empty/error states |
| `src/components/layout/AppShell.tsx` | Sidebar, header (assessment switcher, search, assistant, theme), page frame |
| `src/components/formParts.tsx` | Form helpers used by the settings and administration screens |
| `src/lib/` | Auth, current assessment, journey (wizard steps), theme, data-loading hook |
| `src/preview/` | Banner and sample data for screens that are not connected to the API yet |
| `src/index.css` | ABH2 brand palette, fonts and colour roles (light and dark) |
| `src/components/icons.tsx` | ABH2 brand icons used in the menu |
| `public/brand`, `public/fonts`, `public/favicon.svg` | ABH2 logos, favicon, Archivo and Azeret Mono (SIL OFL) |

Brand rules followed throughout: square corners, no shadows or gradients, colour only through the tokens in `index.css`, the accent colour at most once per view.
