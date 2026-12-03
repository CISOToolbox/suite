# Changelog

Every release has its section here, written at release time from the
changes since the previous one and published as the GitHub release notes.

## 0.15.0 — 2026-12-03

### Modules

- pilot: 1.5.0 → **1.6.0**
- risk: 1.3.0 → **1.4.0**
- compliance: 1.3.0 → **1.4.0**
- audit: 1.3.0 → **1.4.0**
- vendor: 1.6.0 → **1.7.0**
- asset: 1.4.0 → **1.5.0**
- access: 1.5.0 → **1.6.0**
- surface: 1.8.0 → **1.9.0**
- appsec: 1.5.0 → **1.6.0**
- watch: 1.3.0 → **1.4.0**

### Upgrade notes

- Deploy Pilot 1.6.0 before or with the other modules: owner and responsible fields now store directory references (`pp:` / `fn:`), which an older Pilot shows raw.
- At first start, each module converts, idempotently, the owner and responsible values that designate one person or one function into references.

### Added

- Functions of the organisation ("CISO", "IT department") held by people of Pilot's directory, usable as owners and responsibles across the modules; a function notifies each of its active holders
- Owner and responsible fields reference a person or a function, so a renamed person or function never leaves a stale value
- Keep Pilot's accounts and match review accounts by login on the perimeter
- A user's status and contract type in Pilot's words (export schema rev 2)
- Every proof has a source, kept by the server (export schema rev 2)

### Fixed

- Drop the users' account state and last login, export schema rev 4
- A language is read with its surrounding spaces removed (ai)
- The digest is written in English, in French on request
- A duplicated audit, an incomplete import and a connector test read in English (api)
- The scan timeout message is written in English (api)
- Texts built in pieces or stored as notes are written in English (api)
- Generated measures, findings and register checks are written in English (api)
- The error messages of every module are written in English (api)

### Changed

- Compress text answers and serve HTTP/2 in the proxy (suite)

### Tests

- The English sweep reads more of the backend and the frontend, with one case for each of its rules

## 0.14.0 — 2026-11-08

### Modules

- pilot: 1.3.0 → **1.5.0**
- risk: 1.1.2 → **1.3.0**
- compliance: 1.1.2 → **1.3.0**
- audit: 1.1.2 → **1.3.0**
- vendor: 1.3.2 → **1.6.0**
- asset: 1.2.2 → **1.4.0**
- access: 1.3.2 → **1.5.0**
- surface: 1.5.2 → **1.8.0**
- appsec: 1.3.0 → **1.5.0**
- watch: 1.1.2 → **1.3.0**

### Added

- One password per module database (compose)
- One shared sign-in router for the nine backend modules — identity providers everywhere (auth)
- Distinguish "not assessed" from 0 in the criticality formula

### Fixed

- Upgrade zlib in ciso-postgres and ciso-backup-agent (images)
- Pin nginx:alpine 1.31.8 (suite)
- A restore session is promoted once (backup-agent)
- Restore workers stop their instance outside the lock (backup-agent)
- Check twice before concluding a database is not running (tools)
- Read a stopped database's reason from this wait's log only (tools)
- Keep load errors, label only complete copies, close outside the lock (backup-agent)
- Report why a restarting database stopped, not its refused connections (tools)
- Name restore sessions and promote in the background (backup-agent)
- Import log_write from audit_common in delete-user (appsec,surface,watch)
- Leave a database password that is already right untouched (tools)
- Refuse --recovery-session and --after-restore together (tools)
- Stop waiting for a database that restarts during its replay (tools)
- Keep pgBackRest's error when a restore fails (backup-agent)
- Bump Mako to 1.4.3 and setuptools to 84.1.0 (deps)
- Keep the directory source setting out of the dispatcher (frontend)
- Declare the finding view's default triage handler (frontend)
- Restrict form targets to the origin in every module CSP (security)
- Build client images from a temporary context (tools)
- Serve the API docs only when ENABLE_API_DOCS is set (suite)
- Apply ALLOWED_EMAIL_DOMAINS and list only approved accounts in the directory
- Refuse project creation, import and duplication to read-only roles (projects)
- Zip 9.0.5, calamine 0.37 and quick-xml 0.42 in the SMB scanner
- Authlib 1.9.1, pyasn1 0.6.5, dnspython 2.9.0 and joserfc 1.7.6 (deps)
- One promotion per module at a time (backup-agent)
- Atomic promotion, and restore sessions that cannot hurt each other (backup-agent)
- Say why a restore session cannot be read instead of looking stuck
- Make promotion work and keep restore sessions consistent (backup-agent)
- Certifi 2026.10.19, dropping the compromised emSign roots (deps)
- Realign an in-place restore without taking a backup (tools)
- Realign in-place restores from any deployment layout (tools)
- Make the restore-session realignment usable as documented (tools)
- Realign a restore session to the current database password (tools)
- Make the password rotation take its backup and fail loudly (tools)
- Pass the settings the env scoping missed, keep IdP secrets in Pilot (compose)
- Segment the stack network (compose)
- Hand each app only the variables it reads (compose)
- No multi-tenant Entra default — an unset tenant is empty, and the README says it is required (auth)
- Every module's write journal records what a route says changed; one journal implementation
- Exact masking docstring; contract checks proxy_common never forces allow_private (proxy)
- Mask a token user name with an empty password, redact credentials in any case, contract reads the validator's AST (proxy)
- Mask a token-only proxy userinfo, keep credentials out of refusals, leave omitted fields as they are (proxy)
- A module released ahead of the suite passes the matrix check outside a release (release-check)
- The AI agent reaches a custom LLM through the outbound proxy

### Changed

- One proxy URL validator in proxy_common, shared by the internal routes and Pilot (proxy)

### Documentation

- The infrastructure images are published (suite)
- PILOT_MODULES also unblocks a pending deletion; the registry resyncs on the menu
- Unblocking a pending deletion needs an empty module URL, not a removed one
- Account deletion removes the Watch digest history and cannot be cancelled
- Drop the manual clean-up after an account deletion
- Describe how --custom-dir stages client add-ons now (suite)
- Note that a personal Google account can predate the Workspace domain
- Point to the Permissions screen, qualify Google sign-in and explain partial deletions
- Widen the email-matching note to every provider and explain account deletion before address reuse
- State that email linking applies to every provider and covers profile edits, brokering and reassigned addresses
- Say when to drop the certifi pin (deps)
- Per-module database passwords and per-container variables
- Require an IdP that owns the email address for generic OIDC
- --strict also requires the matrix row to equal the VERSION files
- The page scanners' redirect policy and how each hop is checked
- A refused origin is reported even when another origin answered
- Only the checks that pin the validated address send the name as SNI
- The JavaScript check reaches each script host as its own exceptions say
- The scripts the JavaScript check finds are fetched by name
- The JavaScript check fetches the scripts it finds by name
- Through the egress proxy the name is resolved by the proxy, which must refuse internal destinations
- The proxy carries the scans too (suite)
- The proxy carries the third-party calls, not the scan probes (suite)
- The scanners reach their targets directly (suite)
- The egress proxy as it now works (suite)

### Tests

- A promoted session expires and holds the port (backup-agent)
- Refuse a private network made external or renamed by an override (compose)
- Check that private networks stay internal once overrides merge (compose)
- Guard the declared event handlers of every module (suite)
- Tie the sweep gate to the handler's user and let every fake reach the creation on the old code
- Cover api_route, qualified models and other owner assignments in the sweep
- Sweep every route file and verb for ungated project creation
- Lock who joins each private network, and that it stays internal (compose)
- Check the networks merged with each override (compose)
- Catch bare and non-environment interpolation, lock S3 egress (compose)
- Check isolation on the parsed files, overrides included (compose)
- One role ladder per module, the same in Pilot and in the module (contracts)
- The login tab title is exactly the logo, a missing page or index title is reported (contracts)
- Each login page carries its own module's name (contracts)
- Every proxy_common copy, Pilot's included, passes allow_private on to ssrf_guard (contracts)
- The backup contract reads the filters, not a string (suite)
- Backups leave out the proxy Pilot pushes (suite)
- Every module that receives the proxy restores it at start-up (suite)
- Every module declares the routes Pilot pushes its settings to (suite)
- Stop collecting the contract checks as no-op tests (suite)

### Maintenance

- Ciso-postgres 16.4 and ciso-backup-agent 16.5 (compose)
- Precise infra image notes (compose)
- Ciso-postgres 16.3 and ciso-backup-agent 16.4 (compose)
- Allowlist the certifi copy inside Opengrep, note when to drop the exception (deps)

## 0.13.0 — 2026-10-05

### Modules

- pilot: 1.2.1 → **1.3.0**
- risk: 1.1.1 → **1.1.2**
- compliance: 1.1.1 → **1.1.2**
- audit: 1.1.1 → **1.1.2**
- vendor: 1.3.1 → **1.3.2**
- asset: 1.2.1 → **1.2.2**
- access: 1.3.1 → **1.3.2**
- surface: 1.5.1 → **1.5.2**
- appsec: 1.2.1 → **1.3.0**
- watch: 1.1.1 → **1.1.2**

### Added

- Unpack Opengrep at build time, ship its LGPL text and an SBOM of what it bundles

### Documentation

- List gophish instead of the retired phish in the suite module table

### Maintenance

- Drop the semgrep lock from the standalone mirror; tmpfs note
- Drop the semgrep environment from the dependency tooling (deps)

## 0.12.1 — 2026-10-03

### Modules

- pilot: 1.2.0 → **1.2.1**
- risk: 1.1.0 → **1.1.1**
- compliance: 1.1.0 → **1.1.1**
- audit: 1.1.0 → **1.1.1**
- vendor: 1.3.0 → **1.3.1**
- asset: 1.2.0 → **1.2.1**
- access: 1.3.0 → **1.3.1**
- surface: 1.5.0 → **1.5.1**
- appsec: 1.2.0 → **1.2.1**
- watch: 1.1.0 → **1.1.1**
- ciso-postgres: 16.1 → **16.2**, ciso-backup-agent: 16.2 → **16.3**

### Fixed

- AppSec: semgrep 1.179.0 on PyJWT 2.15.0, and trivy 0.75.0, in the image.
- Surface: nuclei 3.11.1, its release zip and templates archive checked against their official sha256.
- `ciso-postgres` and `ciso-backup-agent` rebased on the current `postgres:16-alpine` (Alpine 3.24.2: openssl, expat, util-linux, python3); the backup agent drops `gosu` and `su-exec`, which it never calls.

### Changed

- `.trivyignore.yaml`, read by the image scan: findings in upstream binaries with no fixed release yet (gosu, gitleaks, nuclei, nginx:alpine's expat and pcre2) are accepted per path or per package version, until 2026-11-03. The scan also runs when the exemptions or the workflow change.

## 0.12.0 — 2026-10-03

### Modules

- pilot: 1.1.3 → **1.2.0**
- risk: 1.0.4 → **1.1.0**
- compliance: 1.0.4 → **1.1.0**
- audit: 1.0.4 → **1.1.0**
- vendor: 1.2.0 → **1.3.0**
- asset: 1.1.0 → **1.2.0**
- access: 1.2.0 → **1.3.0**
- surface: 1.4.0 → **1.5.0**
- appsec: 1.1.4 → **1.2.0**
- watch: 1.0.4 → **1.1.0**

### Added

- Non-conformity and derogation register in Compliance, Surface, AppSec, Access and Vendor, consolidated live in Pilot: non-conformities on one or several items, remediation through corrective measures, time-boxed derogations that never count as compliant.
- `tools/` ships the i18n packaging (`i18n-apply.sh`, `i18n-package.py`, `i18n.conf`) that `tools/build-client-image.sh --langs` runs.

### Changed

- Every image installs a complete dependency lock with hashes (`<module>/requirements-lock.txt`), transitive dependencies included; semgrep's environment (AppSec) and the build tools of source-only packages (Watch) are hashed too.
- Client add-ons layered by `Dockerfile.addons` install their Python dependencies from their own hashed lock (`BASE_LOCK=<image lock> bash tests/lock-deps.sh <add-on>`); without one, only what the image already holds is accepted. **A client add-on that adds a package must now ship its lock.**
- The CI unit tests run on Python 3.13 from `<module>/requirements-test-lock.txt`: the image lock plus the test tools, with hashes.
- `tests/check-deps-drift.sh` checks the image, build and unit-test locks; `tests/lock-deps.sh` generates all three.
- GitHub Actions move to their Node.js 24 releases.

### Fixed

- Security updates: PyJWT 2.15.0 (GHSA-42vr-xj54-vc7v), urllib3 2.8.0, anyio 4.14.2 (GHSA-82r6-8w77-94w6); semgrep 1.177.0.
- `tools/release-check.sh` verifies the tag the compose pins and counts real image architectures.

### Documentation

- `TRANSLATING.md` and the README describe what `i18n.conf` and `--langs` actually do; comments and docs point only at files shipped in the repositories.

## 0.11.0 — 2026-09-08

### Modules

- pilot: 1.1.2 → **1.1.3**
- risk: 1.0.3 → **1.0.4**
- compliance: 1.0.3 → **1.0.4**
- audit: 1.0.3 → **1.0.4**
- vendor: 1.1.3 → **1.2.0**
- asset: 1.0.3 → **1.1.0**
- access: 1.1.2 → **1.2.0**
- surface: 1.3.1 → **1.4.0**
- appsec: 1.1.3 → **1.1.4**
- watch: 1.0.3 → **1.0.4**

### Added

- Surface: Microsoft Defender connector — a host discovered by the connector arrives enabled with the connector as its only active scanner; disabling the host silences its findings
- Vendor: threat methodology — maturity and confidence floored at 1, distinct "unassessed" threat state
- Access: service-account lifecycle and dashboard charts
- Asset: dashboard charts

### Changed

- Every image republished under a new tag so that the published code and the images agree (the previous 0.10.1 images predated several merged fixes)
