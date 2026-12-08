# Porting guide

Goal: drop-in Rust replacement for the ExcaliDash **0.6.5** backend. The unmodified upstream frontend must not notice any difference, and an existing Prisma SQLite `dev.db` must stay bidirectional (Rust <-> upstream Node).

## Source of truth

- Read-only upstream checkout (gitignored): `upstream-ref/excalidash` (`v0.6.5`).
- Port **behaviour**, not style: match status codes, JSON bodies (keys, types, key order where practical), error messages, validation rules, DB side effects (including `updatedAt`), cookies/headers, and log lines.
- Handlers sit behind the Express-parity middleware chain in `src/http/mod.rs` (request id, https redirect, helmet, cors, body parsing, logging, rate limit, CSRF for non-`/auth/` mutations, onboarding gate, ETag/304) — do not re-implement those in handlers. Auth routes call `helpers::require_csrf(&ctx)?` where upstream calls `requireCsrf`.

## Database rules (Prisma 5 + SQLite/PostgreSQL compatibility)

- Write SQL in SQLite dialect with `?N` placeholders through `crate::sql`; `src/sql/pg.rs` translates it for PostgreSQL (add any new `BOOLEAN` or `TIMESTAMP(3)` columns to `BOOL_COLUMNS` / `TIMESTAMP_COLUMNS`).
- Store timestamps as integer milliseconds (`chrono::Utc::now().timestamp_millis()`), matching Prisma's SQLite representation; accept legacy TEXT timestamps when reading.
- Always update `updatedAt` on mutations for models that define it (Prisma `@updatedAt` is application-level, not a DB trigger; e.g. `RefreshToken` has no `updatedAt` column).
- Booleans are `0`/`1` in SQLite; keep `PRAGMA foreign_keys = ON` semantics intact.

## Express & JS quirks to keep

- `typeof x === "string"` validation, JS whitespace trimming (`security::js_trim`), and UTF-16 string lengths (`util::js_len`, `util::js_slice`).
- Match upstream Zod error bodies for both `NODE_ENV=production` (default in tests) and development branches.
- Express route matching is case-insensitive with automatic `OPTIONS`; regenerate `src/http/express_routes.rs` via `python3 -I tools/gen_express_routes.py upstream-ref/excalidash > src/http/express_routes.rs` when routes change.

## Footprint & runtime rules

- Keep dependencies lean (enforced by `tests/footprint_deps.rs`: no `openssl`, `aws-sdk`, `async-std`, or `smol`).
- Offload heavy CPU work (`bcrypt`, `scrypt`, `zip`, image processing) to `spawn_blocking` / `db.call`.
- Never touch live deployment containers, volumes, or secrets during local testing.
