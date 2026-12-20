# INFINITY FUSED full-stack foundation

## Implemented
- FastAPI and SQLAlchemy backend. SQLite is the local default; DATABASE_URL accepts a PostgreSQL connection URL.
- Registration, sign-in, scrypt password hashing, signed 12-hour HTTP-only sessions with server-side revocation records, and double-submit CSRF checks.
- User-owned recovery cases with owner filtering; admin-only case status changes.
- Admin-only catalogue management, customer order requests and a bounded audit-event feed.
- Order requests do not charge, hold, transfer or collect money.
- Same-origin responsive PWA shell. Service worker caches static shell assets only, never API responses.
- Security headers, optional host allowlist and regression tests.

## Local run
1. Install Python 3.12 or newer.
2. Run: pip install -r backend/requirements.txt
3. Set APP_SECRET_KEY to a random value of at least 32 characters.
4. Set ADMIN_USER_IDS to the numeric user ID of an administrator verified out-of-band. Never grant administrator access based only on a self-entered email address.
5. Run: PYTHONPATH=backend uvicorn app.main:app --reload
6. Open http://127.0.0.1:8000. Health: /api/health. Development API docs: /api/docs.

## Persistent savings and administrator dashboard
- Savings goals are database-backed and scoped to the authenticated owner. Users can create, update progress, and delete goals; progress cannot exceed the target.
- Admin dashboard exposes aggregate counts, all recovery cases, and order requests only to server-configured administrator user IDs. Case status changes are audited.
- New SQLAlchemy tables: `savings_goals` and `session_tokens`. Production schema is represented by ordered SQL migrations in `backend/migrations/`; apply and verify them before deploying. Local development uses `create_all` only.

## Production gate — not cleared
Before real customer data: add email verification, password reset, MFA, distributed login throttling, database migration application and verification, encrypted backups and tested restores, retention/deletion policy, consent and privacy notices, dependency/SAST/DAST scans, independent security review, and external immutable audit storage. Configure APP_ENV=production, APP_SECRET_KEY, COOKIE_SECURE=true and ALLOWED_HOSTS. Do not rely on create_all for production migrations.

Bank integrations require official authorized APIs and separate provider approval. Payment checkout requires a regulated provider and legal review. Never collect bank passwords, PINs, OTPs or full card credentials. This MVP does not custody funds, initiate transfers, promise reimbursement or guarantee returns.

## SunFirewall / Theatre of Truth Transfer
Deny by default; authenticate every private API; filter records by owner; require server-configured admin identity for privileged actions; validate CSRF on mutations; record important changes. App-level audit events are not tamper-proof against a database owner and must be exported to separately controlled immutable storage for stronger assurance. The APEX proof protocol remains separate; this app does not claim zkVM verification or cryptographic attestation.

## Vercel deployment configuration
- Root `requirements.txt` delegates to `backend/requirements.txt`; `[tool.vercel]` points Vercel's Python runtime at `backend.app.main:app`.
- The frontend is served by the same FastAPI app from the repository `frontend/` directory; `vercel.json` explicitly includes those static assets in the Python function bundle.
- Production deploy requires a ready PostgreSQL URL, `APP_ENV=production`, a random `APP_SECRET_KEY` (32+ characters), `ADMIN_USER_IDS` set to the verified numeric administrator ID, `COOKIE_SECURE=true`, and `ALLOWED_HOSTS` set to the production hostname. Never commit secrets.

## Deployment status
A Dockerfile and CI workflow are included. No live hosting project, production database, domain, payment account or production secret was created. The connected Supabase projects were rechecked on 2026-12-20 and still report `COMING_UP` and `INACTIVE`; neither is ready for database operations. No new or paid project was created. Production deployment remains blocked until a ready database, secrets, hosting configuration and production controls are supplied and verified.
