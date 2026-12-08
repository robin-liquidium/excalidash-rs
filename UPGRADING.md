# Tracking upstream ExcaliDash releases

This backend mirrors ExcaliDash **0.6.5** (`31f82f4`). The frontend is never forked: the
image copies the upstream frontend build, so a new release mostly means porting backend
changes and bumping two pins.

## 1. See what changed

```sh
cd upstream-ref/excalidash            # gitignored checkout (re-clone if missing)
git fetch --tags
OLD=v0.6.5 NEW=v0.6.6                 # example
git diff --stat $OLD $NEW -- backend/src backend/prisma frontend/nginx.conf.template e2e
git log --oneline $OLD..$NEW -- backend
```

Triage the diff into buckets:

| Upstream path | Rust counterpart |
|---|---|
| `backend/prisma/migrations/sqlite/*` | copy new folders into `prisma/migrations/` (embedded at build time, applied with Prisma-identical bookkeeping) |
| `backend/prisma/migrations/postgresql/*` | copy new folders into `prisma/migrations-postgresql/`; new BOOLEAN or TIMESTAMP(3) columns go into `BOOL_COLUMNS` / `TIMESTAMP_COLUMNS` in `src/sql/pg.rs` (literal 0/1 and ms translation) |
| `backend/prisma/schema.prisma` | `prisma/schema.prisma` (reference) + affected row structs/queries |
| `backend/src/config/**`, `config.ts` | `src/config.rs` |
| `backend/src/index.ts`, `server/csrf.ts`, `middleware/**`, `security.ts` | `src/http/**`, `src/security.rs` |
| `backend/src/auth/**` | `src/auth/**`, `src/bootstrap.rs`, `src/mail.rs` |
| `backend/src/routes/dashboard/**` | `src/routes/dashboard/**` |
| `backend/src/routes/files.ts`, `routes/storage*`, `s3.ts`, `fileProcessing.ts` | `src/routes/files.rs`, `src/routes/storage.rs`, `src/s3.rs`, `src/files.rs` |
| `backend/src/routes/importExport/**` | `src/routes/import_export/**` |
| `backend/src/server/socket*.ts`, `authz/**` | `src/socket.rs`, `src/authz.rs` |
| `backups/`, `db/sqliteMaintenance.ts`, `server/storageDoctor.ts`, `routes/system/**` | `src/backups.rs`, `src/sqlite_maintenance.rs`, `src/storage_doctor.rs`, `src/routes/system.rs` |
| `frontend/nginx.conf.template` | `src/http/static_files.rs` (headers, cache rules) |
| `backend/src/__tests__/*` | `tests/*.rs` (port new/changed cases) |

Routes are generated into `src/http/express_routes.rs` and verified by `tests/diff/run.sh` and `tests/e2e/run.sh`.

## 2. Port

- Follow `docs/PORTING.md` (Prisma date/bool encoding, `updatedAt`, Express quirks). Write SQL
  in the SQLite dialect with `?N` placeholders through `crate::sql`; it runs unchanged on
  PostgreSQL (see `src/sql/pg.rs` for what the translator handles).
- New, removed or renamed routes: regenerate the Express route table (case-insensitive
  matching + automatic `OPTIONS`):
  `python3 -I tools/gen_express_routes.py upstream-ref/excalidash > src/http/express_routes.rs`.
- New migration: copy the folder, then `cargo test` — the migration runner test applies all
  migrations on an empty DB, and `tests/diff` checks the schema against Prisma's.
- Bump `VERSION` and the frontend pin `FRONTEND_IMAGE` in `Dockerfile` (and `tests/diff/compose.yaml`,
  `tests/e2e/run.sh` defaults) to the new upstream tag.

## 3. Verify (all must pass before release)

```sh
export PATH=$HOME/.cargo/bin:$PATH
cargo test                                   # unit + black-box integration tests
docker build -t excalidash-rs:dev .
tests/diff/run.sh                            # Node vs Rust differential scenario (bump image tags inside)
tests/e2e/run.sh all                         # upstream Playwright suite against the Rust image

# PostgreSQL (throwaway server on a loopback port)
docker run -d --name exrs-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test --tmpfs /var/lib/postgresql/data \
  postgres:17-alpine -c max_connections=500
EXCALIDASH_TEST_PG=postgresql://postgres:test@127.0.0.1:55432 cargo test --features postgres
docker build --build-arg FEATURES=postgres -t excalidash-rs:dev-pg .
DIFF_DB=postgres RUST_IMAGE=excalidash-rs:dev-pg tests/diff/run.sh
PG=1 RUST_IMAGE=excalidash-rs:dev-pg tests/e2e/run.sh anonymous
docker rm -f exrs-pg
tests/realdata/run.sh                        # copy of the live DB: Rust → upstream round trip
tests/footprint/run.sh                       # RAM/image size vs targets
```

## Vendored hyper

`vendor/hyper` carries two small patches (exact header-name spellings, `Content-Length: 0` on
204). When bumping hyper in `Cargo.lock`, replace the vendored copy with the new version and
re-apply the patches marked `excalidash-rs patch` (see `vendor/README.md`); `tests/diff`
compares header names case-sensitively and fails if they are lost.

## 4. Release

Tag the commit, build the image, then follow `MIGRATING.md` (backup first, rollback = previous
image tag).

---

## Remaining differences

Everything else — status codes, headers (incl. `Server`, framing, CORS, cache headers), JSON
bodies and key order, cookies, routing quirks, static-file semantics, sanitiser output,
validation issues in dev mode, date parsing — is verified identical against upstream
(see Verification in README.md). What remains:

Header names are sent with upstream's exact spellings (e.g. `X-Request-ID`, `ETag`,
`RateLimit-Policy`, lowercase `cache-control` on engine.io) and 204 preflights carry
`Content-Length: 0` like Express — both through the vendored hyper patches in `vendor/`.

**PostgreSQL (matches upstream on PostgreSQL, differs from SQLite by design)**
- Search (`contains`) is a case-sensitive `LIKE` on PostgreSQL, case-insensitive on SQLite,
  without wildcard escaping on either — same as Prisma.
- The PostgreSQL baseline migration seeds no `bootstrap-admin` row (the SQLite history does).
- Scheduled backups log `[backup] Scheduled backups currently support SQLite file: DATABASE_URL
  values only.` on each run; SQLite auto-vacuum/reclaim and PRAGMAs are skipped.
- Prisma engine knobs without an equivalent are ignored: `pool_timeout`, `socket_timeout`,
  `pgbouncer`, `statement_cache_size`, and client certificates (`sslidentity`/`sslpassword`).
- Not in the default image: build with `--build-arg FEATURES=postgres` (+0.6 MB binary).

**Deliberate deviation: security headers on the app page**
- Upstream's nginx sends its security headers (CSP, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`, `X-Content-Type-Options`) everywhere except on the HTML shell (an
  `add_header` inheritance quirk; reported upstream as GHSA-r343-6gfx-3pcp). excalidash-rs also
  sends them on the HTML shell. The CSP's `script-src` additionally allows the shell's own inline
  scripts by hash, `'unsafe-eval'` and `'wasm-unsafe-eval'`: Excalidraw's font subsetting
  (exports) is Emscripten-compiled and needs both; without them it falls back to the esm.sh CDN,
  which `font-src` blocks. `tests/diff` checks these headers are present and otherwise identical.

**Not observable by clients (protocol level)**
- The WebSocket `101` handshake also carries a `Date` header (Node's `ws` writes only
  `Upgrade`, `Connection`, `Sec-WebSocket-Accept`).

**Implementation choices with identical responses**
- JS/CSS ship pre-gzipped in the image and are inflated on the fly for clients without gzip;
  nginx compresses on the fly. Same bytes, `Content-Encoding`, `Vary`, weak ETag, chunking
  (verified in tests/diff).
- Server-to-S3 calls use short-lived SigV4-presigned URLs; S3 error texts come from the
  service's XML `<Message>`/`<Code>` (what the AWS SDK surfaces as `error.message`).
- Sanitiser: ammonia (html5ever) configured to DOMPurify's semantics — output verified
  byte-identical on tests/fixtures/sanitize_corpus (127 texts × 2 lengths, 14 SVGs) and on the
  real previews of the live data.
- A legacy-import BLOB scene column is read as `{}`.

**Rust-only environment variables**
- `EXCALIDASH_THEME_FOLLOW_SYSTEM=true` (default off): the bundled frontend follows the OS
  light/dark setting. `index.html` gets one extra script (OS theme → cookie + the app's
  localStorage preference mirror) and `GET/PUT /auth/preferences` answer with that theme.
  Theme changes apply live on non-editor pages and on the next load in an open editor; a manual
  toggle lasts until the next load. Upstream frontend files stay unmodified.
- `FRONTEND_DIST_DIR` (default `/app/public` when present; `none` = backend-only mode),
  `EXCALIDASH_ENTRYPOINT=1` (docker-entrypoint duties: persisted secrets, migration lock),
  `EXCALIDASH_BACKEND_ROOT` (upstream's `backendRoot`), `EXCALIDASH_BLOCKING_THREADS`
  (default 8), `EXCALIDASH_GITHUB_API_URL` (tests only). Upstream's entrypoint variables
  `RUN_MIGRATIONS`, `MIGRATION_LOCK_TIMEOUT_SECONDS`, `DATABASE_PROVIDER` are honoured.
- AWS default credential chain variables (`AWS_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`,
  `AWS_CONFIG_FILE`, `AWS_SESSION_TOKEN`, `AWS_WEB_IDENTITY_TOKEN_FILE`/`AWS_ROLE_ARN`,
  `AWS_CONTAINER_CREDENTIALS_*`, `AWS_EC2_METADATA_*`) are read like the AWS SDK does.

## Heavy crates (justification)

| Crate | Why |
|---|---|
| axum + hyper + tokio (current-thread runtime) | HTTP server; one worker thread, blocking pool for SQLite/bcrypt/scrypt |
| socketioxide | Socket.IO v5 protocol compatible with the unmodified `socket.io-client` |
| rusqlite (bundled SQLite) + r2d2 | Prisma-compatible SQLite access; 4-connection pool, 1 MiB page cache each |
| postgres + tokio-postgres-rustls (`postgres` feature only) | PostgreSQL client with rustls TLS; not compiled into the default image |
| reqwest + rustls (ring) + webpki-roots | outbound HTTPS (OIDC, Resend, GitHub, S3) without OpenSSL or system certs (scratch image) |
| lettre (rustls) | SMTP password-reset delivery (nodemailer equivalent) |
| rusty-s3 | S3 request signing without the AWS SDK |
| ammonia | HTML/SVG sanitisation (DOMPurify equivalent) |
| jsonwebtoken (rust_crypto) | HS256 sessions + OIDC ID-token verification (RS/PS/ES256/ES384/EdDSA) |
| p521, k256 (ecdsa only) | OIDC ES512 / ES256K ID tokens (not covered by jsonwebtoken) |
| bcrypt, scrypt | Node-compatible password hashes and API-key hashes |
| zip (flate2) | `.excalidash` archives compatible with JSZip/archiver |
| brotli | snapshot field codec (`br1:`), Node zlib-compatible |
