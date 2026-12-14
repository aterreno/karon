# Web UI Rules (`web/`)

- **TypeScript strictness**: Keep `web/src/types.ts` strictly aligned with Go response structs in `internal/server/db.go`.
- **Null-safe API rendering**: Always guard array/map fields from Go JSON (e.g. `(item.runtimes || [])`, `counts?.CRITICAL || 0`) so empty datasets never throw.
- **Verification**: Run `npm --prefix web test && npm --prefix web run build` after any UI change.
- **Component tests**: Add or update Vitest + Testing Library coverage in `web/src/__tests__/` whenever adding new views, filters, or interactive drill-downs.
