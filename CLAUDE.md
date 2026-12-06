# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Confidentiality — hard rule

Never commit real production/testing data or metadata referencing it
(usernames, handles, log excerpts, screenshots) — use synthetic
placeholders (`authelia/users.template.yml` is the model). Never commit
local development filepaths (`/Users/<name>/...` etc.); only relative
project paths. Never commit `.env`, `authelia/users.yml`, or anything in
`certs/` (all gitignored).

## Planning

For any non-trivial change (>1 file or any root-cause fix), present a plan and wait for approval BEFORE editing code. Do not start with Edit/Write on a fresh investigation.

## What this repo is

The federation's edge gateway — pure infra, no application source. Three
pulled, digest-pinned images: **Caddy** (TLS on `:443` + `:80` redirect,
path routing, `forward_auth`, identity-header injection), **Authelia**
(file-backed users, SQLite state, filesystem notifier — airgap-clean, no
SMTP/egress), and **python** for `auth-audit` and `auth-retention`, which
run stdlib scripts mounted from `audit/` (login attempts and account changes
as audit events; deleting Authelia's login records after a period). Caddy's
are the only published host ports in the whole production federation.

`README.md` is the entry point — what the gateway is, the routing table,
and a quickstart. The operator runbooks live in `docs/`, indexed by
`docs/README.md`: `docs/configuration.md` (every env var),
`docs/user-accounts.md` (provisioning, first-start secrets, sessions),
`docs/tls-runbook.md` (cert sources, client trust, `EDGE_HOST` rules),
`docs/identity-contract.md` (the trusted-header contract and the
admins-group `/grafana` gate), `docs/audit.md` (the audit events
`auth-audit` writes), `docs/portal-tokens.md` (the vendored
design tokens and their CI checks). Architecture decisions:
`docs/decisions/`. Design rationale:
`docs/2026-07-23-edge-plane-design.md`. Pinned image
references: `docs/images.md` — the source of truth CI and compose must
match.

## Commands

There is no build. The tests are config validation, an end-to-end smoke
script, and a stdlib `unittest` suite for `audit/` (`auth-audit`,
`auth-retention`). Bespoke
Makefile (data-plane/obs-plane pattern), not `common.mk`; no `make verify`,
no `bundle-dev`.

```bash
make up             # production shape (:443/:80 only); requires .env + authelia/users.yml
make up-dev         # + whoami header-echo upstream and its /whoami route
make smoke          # end-to-end auth/header contract test — needs a running `make up-dev`
make health         # caddy + authelia readiness, auth-audit export, auth-retention
make retention-dry-run [DAYS=n]   # what auth-retention would delete now (counts only)
make logs S=caddy   # tail one service (omit S= for all)
make down           # stop, volumes preserved
make user           # hash a password for authelia/users.yml (argon2)
make secret         # generate a random secret for .env
make totp U=<user>  # provision a user's TOTP (prints the otpauth URI); FORCE=1 replaces; needs auth-audit up (recorded)
make ca-export      # write internal CA root to edge-ca-root.crt
make bundle         # airgap tarball of the latest annotated tag
EDGE_PLANE_VERSION_OVERRIDE=<v> make bundle   # bundle the working tree instead
make nuke           # DESTROYS edge-state + edge-ca volumes — interactive; new CA root on next up
```

`.env.example` follows deploy's shared format (deploy
`docs/runbooks/env-sync.md`, For member authors); check with
`python3 -B ../deploy/scripts/check_env_examples.py .`.

First-time setup: `cp .env.example .env` (set `EDGE_HOST`, the `AUTHELIA_*` secrets and the six `*_EDGE_SECRET`s —
storage encryption key must be right **before first up**, see
`docs/user-accounts.md`),
`cp authelia/users.template.yml authelia/users.yml`, `make user`.

Local CI equivalents (what `.github/workflows/ci.yml` runs):

```bash
docker compose --env-file .env -f docker/compose.yaml config --quiet            # compose validation
docker run --rm -e EDGE_HOST=127.0.0.1 -v "$PWD/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v "$PWD/caddy/conf.d:/etc/caddy/conf.d:ro" <pinned caddy image> \
  caddy validate --config /etc/caddy/Caddyfile                                  # Caddyfile validation
./scripts/check-edge-secrets.sh                                                 # every upstream sends its own X-Edge-Secret
./scripts/check-tokens-vendor.sh                                                # landing/tokens.css vendoring header
./scripts/check-no-literal-dimensions.sh                                        # portal font-size/border-radius must be tokens
./scripts/check-favicon-versions.sh                                             # portal favicon links carry ?v=<sha256[:8]>
python3 -m unittest discover -s audit/tests -t audit                            # auth-audit + auth-retention (also run in the pinned python image)
./scripts/smoke.sh                                                              # after make up-dev; also checks the audit export
```

CI also runs shared infra checks (yamllint, shellcheck, and a drift-check
of `scripts/bundle-lib.sh` against its canonical copy in
`nos-tromo/.github` — never hand-edit that file; re-vendor it).
`audit/audit_event.py` and `audit/audit_runtime.py` are vendored the same
way (byte-identical copies of the hub's `configs/audit/`, checked by its
`validate_audit_lib.py`): never edit them, never let a formatter touch them. The portal
similarly vendors `landing/tokens.css` from `nos-tromo/infra-ui`
(`dist/tokens.css`); `scripts/check-tokens-vendor.sh` checks its header
records a canonical source + pinned ref, either a commit or a release tag
(no live network fetch — this repo is airgap-first, not because infra-ui
lacks a stable ref) — never hand-edit that file either; re-vendor it per
`docs/portal-tokens.md`'s "Re-vendoring" section and the file's own
header comment. `scripts/check-no-literal-dimensions.sh` guards the other half of
that vendoring: it fails if any portal page's `font-size`, the `font`
shorthand, or any `border-radius` (including longhands) resolves to
anything but one of the vendored `--text-*`/`--radius-*` tokens, a CSS-wide
keyword, or the `border-radius: 50%` circle exception — see
`docs/portal-tokens.md`'s "Enforcing the dimensional scale" section and
the script's own header comment.

Releases: bump the one-line `VERSION` file in the PR; the `release-tag`
workflow mints the annotated `vX.Y.Z` tag on merge to `main`.

## Architecture

### The trusted-header contract (the load-bearing thing)

Every request through the gateway follows strip → auth → inject:

1. `strip_identity` snippet (`caddy/Caddyfile`) unconditionally deletes
   client-supplied `X-Auth-User`, `X-Auth-Email`, `X-Auth-Groups`,
   `X-Auth-Name`, and all `Remote-*` headers before any routing.
2. `authed` snippet runs `forward_auth` against `authelia:9091`;
   unauthenticated requests redirect to the `/auth` portal.
3. On success, `copy_headers` renames Authelia's `Remote-User` →
   `X-Auth-User`, `Remote-Email` → `X-Auth-Email`, `Remote-Groups` →
   `X-Auth-Groups`, and `Remote-Name` → `X-Auth-Name` for the upstream.
   `X-Auth-Name` (the `displayname` from `authelia/users.yml`) is
   decorative — UI display only, e.g. the portal's greeting; apps must
   keep keying identity on `X-Auth-User`.
4. Each app's `reverse_proxy` also sets `X-Edge-Secret` (that app's own
   secret from `.env`, e.g. `DOCINT_EDGE_SECRET`) and `X-Request-ID`
   (`{http.request.uuid}`). The apps trust `X-Auth-*` only with a matching
   secret: their backends share `inference-net`/`data-net` with other
   containers. `strip_identity` also removes client-sent `X-Edge-Secret`.
   Keep the value quoted (`"{$DOCINT_EDGE_SECRET}"`) so an unset secret
   becomes an empty header instead of a parse error; snippet arguments
   (`{args[0]}`) are not a substitute — an empty one leaves the literal
   placeholder in the header. obs-plane's two Grafanas get the same pair
   (`GRAFANA_EDGE_SECRET`, `AUDIT_EDGE_SECRET`), checked by a guard in
   front of each; the audit viewer's guard refuses requests without it.
5. Each upstream's `reverse_proxy` also imports `no_session_cookie`, which
   cuts Authelia's `authelia_session` out of the `Cookie` header: an
   upstream holding it could replay it at the gateway as the user. A new
   route needs the import too; `scripts/check-edge-secrets.sh` fails
   without it. If the cookie's `name:` in `authelia/configuration.yml`
   changes, change the snippet and that script's `SESSION_COOKIE` with it.

The `access_log` snippet writes one filtered JSON line per request (no
query string, no headers; `user` from `X-Auth-User`, request id as
`uuid`). See `docs/identity-contract.md`.

`Authorization` passes through untouched — it is not part of the contract
(upstreams use it internally). Downstream apps (docint,
Nextext) consume `X-Auth-User` fail-closed; the whole model is
sound only because production publishes no other host ports, the gateway
strips before injecting, and each app checks its edge secret — the first
two are what `scripts/smoke.sh`'s spoof test proves (forged
`X-Auth-User: mallory` must never reach the upstream; a forged
`X-Edge-Secret` or `X-Request-ID` must be replaced). Any Caddyfile change
should keep that test passing.

### Caddyfile ordering traps (why the file is shaped the way it is)

These were all hit in anger; don't "simplify" them away:

- Proxies needing auth must live inside `handle` blocks: at site level
  Caddy orders `forward_auth` **before** `request_header`, so
  `strip_identity` would delete the headers `copy_headers` just injected.
- Every app matcher covers the bare prefix too (`/docint` and
  `/docint/*`) — the path matcher alone misses the slash-less form
  (gateway 404).
- Bare `/auth` must be matched: Authelia's login redirects target the
  slash-less portal URL, which must not fall into the authenticated
  catch-all (redirect loop → 404 after login).
- The `/ghostwriter` block has no `flush_interval` and no `stream_timeout`,
  on purpose: its answers are server-sent events, which Caddy flushes at
  once, and `stream_timeout` caps streaming requests such as WebSockets.
  Adding either risks buffering or cutting a long, silent tool turn.
- `default_sni {$EDGE_HOST}` is required because RFC 6066 forbids SNI for
  literal IPs — without it every handshake to an IP `EDGE_HOST` fails.
- App route prefixes are NOT stripped — each SPA serves under its
  sub-path.

### Other structural facts

- Caddy joins **only** `edge-net` (external network; `make network`
  creates it) plus the project-internal default network where Authelia
  lives — never `inference-net`/`data-net`. Authelia is on the internal
  network only, reachable solely via Caddy. Upstreams are reached by
  `edge-net` alias (`docint-frontend`,
  `nextext-frontend`, `translator-frontend`, `ghostwriter-frontend`,
  `grafana`, `grafana-audit`);
  this repo does not own those services. Do not route Qdrant/
  `vllm-router` — that is the seam violation the network design prevents.
- Three external volumes: `edge-state` (Authelia's encrypted SQLite —
  TOTP secrets, sessions) and `edge-ca` (Caddy's internal CA + private
  key) — `docker compose down -v` can't destroy them; only `make nuke` —
  and `edge-audit-state` (`auth-audit`'s export positions, also mounted
  read-only by `auth-retention`), which even `make nuke` keeps so a
  replaced Authelia database is recorded as such.
  A fourth, `edge-notify`, is deliberately project-scoped rather than
  external: it carries Authelia's filesystem notifications (the one-time
  codes the `/auth-code` viewer renders), which are short-lived, not
  durable identity state. Caddy gets it beside a *file* bind of
  `authcode/index.html`, never nested inside a directory bind of
  `authcode/`: Docker Desktop silently drops a mount nested inside a bind
  for compose-created containers, so the viewer would render "no code
  pending" forever.
- Access control lives in `authelia/configuration.yml`: `default_policy:
  deny`, with a domain-wide catch-all rule granting `EDGE_AUTH_POLICY`
  (default `two_factor`; `make up-dev` sets `one_factor`, which the smoke
  test's password-only login relies on) — so in practice every provisioned
  account reaches every routed app. There is no `one_factor` exception:
  a one-time code readable with the password alone (e.g. at `/auth-code`)
  lets a session elevate and replace the user's second factor — measured,
  even with `elevated_session.require_second_factor` — so TOTP is
  admin-provisioned (`make totp`). Resource patterns are `(?i)` because
  Caddy's path matcher is case-insensitive and Authelia's regex is not
  (`/Grafana/` otherwise skipped the gate). The exception is `/grafana`,
  admins-group only via a match-then-explicit-deny rule pair placed ahead
  of the catch-all (order matters, first match wins; without the explicit
  deny a non-admin falls through and is let in). `/audit` (obs-plane's
  `grafana-audit`) is the same pair for the group `audit` — not `admins`:
  operating the stack and reviewing data access are separate duties. The
  smoke test asserts both gates refuse a non-member in any letter case. The
  gateway's access log (the `access_log` snippet) is routed by obs-plane into
  that audit lane, so reading the trail is itself recorded. The file is rendered with `X_AUTHELIA_CONFIG_FILTERS=template`,
  which is what lets those rules read `EDGE_HOST` from the environment.
- Dev vs prod divergence is a whole-directory swap:
  `compose.override.yaml` replaces the `caddy/conf.d` mount with
  `caddy/conf.d.dev` (containing the `/whoami` route) because Docker
  can't nest a file mount inside a read-only bind-mounted directory.
  Production ships only `caddy/conf.d/empty.caddy`; the whoami image is
  never bundled. The same class of trap is why `authcode/` is mounted as a
  single file rather than a directory (see the `edge-notify` bullet above).
- The portal's announcement section renders the Markdown file that
  `EDGE_ANNOUNCEMENT_FILE` names in `announcements/` (mounted as a directory
  at `/srv/portal/announcements`; `/srv/portal`, a rootfs path, is the
  landing `templates` root — so file functions reach only that and
  `info/`; `docs/configuration.md#portal-announcement`). It is
  read with `readFile`, **never `include`**: `include` runs the file as a
  template, and `{{env "…_EDGE_SECRET"}}` in it would put the edge secrets
  on every user's page — `scripts/smoke.sh` asserts the fixture's template
  syntax stays text. The guard in `landing/index.html` (non-empty, `.md`,
  exists, not a directory) must stay: a `readFile` error fails the whole
  landing page.
- `/info/<name>` serves `info/<name>.md` (mounted at `/srv/portal/info`)
  through `landing/info.html`, **without login** — the privacy notice the
  Authelia login page links (`EDGE_PRIVACY_POLICY_LINK`) is due before
  the login (`docs/configuration.md#portal-information-pages`). That route's
  templates root is `info/` alone, so the public page can't reach the
  announcements; the name must match `^[a-z0-9-]+$` (else `httpError 404`),
  which is what keeps the committed `*.example.md` templates unserved; the
  same `readFile`-never-`include` rule applies, and the page renders no
  identity. Host texts are gitignored; only the German templates and the
  `smoke.md` fixture are committed. The footer on both pages links the five
  known names only when their file exists — `scripts/smoke.sh` checks that.
- The favicon set (`landing/favicon.svg`, `favicon-32.png`, `favicon.ico`,
  `apple-touch-icon.png`) is served by the unauthenticated `@brand` route,
  beside `@tokens`; every portal page links it absolutely, each link with
  `?v=` and the first 8 hex digits of the file's SHA-256, since a browser
  keeps a favicon by its URL whatever the cache headers say
  (`scripts/check-favicon-versions.sh` holds the pages to it in CI; a
  redrawn icon means new digits in every page). Authelia's login
  page serves the same `landing/favicon.ico`, mounted as a file at
  `/config/assets/favicon.ico` (`server.asset_path`; CI's config validate
  mounts it too, since Authelia refuses a missing asset directory). The
  family's rules live in infra-ui's `docs/app-icons.md`.
- `auth-audit` (`docs/audit.md`) has no network: it reads Authelia's
  database (`edge-state`, read-only mount, `mode=ro` connection) and the
  `authelia/` directory (read-only — a directory, so an editor's
  rename-over stays visible), and writes hash-chained events to its stdout.
  Its chains (`service: edge-plane`) all start in this container — the
  account targets run their emitter there via `docker compose exec`
  (`scripts/audit-admin.sh`), never in a one-off container — so obs-plane
  binds them to the `auth-audit` compose service. The account targets
  refuse to run while it cannot record. Never write to Authelia's
  database from it — deleting is `auth-retention`'s job.
- `auth-retention` (`docs/audit.md#retention`,
  `docs/decisions/0003-auth-retention-deletes-authelia-records.md`) is the
  only writer to Authelia's database besides Authelia: it deletes the
  rows of `authentication_logs`, `one_time_code`, `identity_verification`,
  `totp_history` and ended bans after `EDGE_AUTH_RETENTION_DAYS` (30).
  Authentication-log rows only up to `auth-audit`'s export position for the
  same database (in doubt: none). Each batch is a `delete` event written
  **before** its `COMMIT` (no record, no deletion), in short `BEGIN
  IMMEDIATE` transactions by primary key — Authelia's busy timeout is 5 s
  and an attempt it cannot insert is lost. Times are parsed (`db_time`),
  never compared as text. It runs as uid 0 because that owns
  `db.sqlite3`, with no capabilities, read-only rootfs, no network. A
  schema guard (verified schema version 24) plus a test that compose pins
  `auth_sweep.VERIFIED_AUTHELIA_IMAGE` stop it on an unchecked Authelia;
  its chain is bound by obs-plane to the `auth-retention` compose service.
- Airgap-first: internal CA by default (no ACME/OCSP/egress), or
  org-issued PEMs via `EDGE_TLS` + `certs/` (see `docs/tls-runbook.md`).
  Never add anything that fetches at runtime. When bumping an image,
  update the digest pin in `docker/compose.yaml`, `docs/images.md`, and
  `ci.yml` together; an Authelia bump also re-verifies `auth-retention`
  (`docs/images.md`, "Bumping Authelia").

## Git & PR Workflow

- Never commit directly to `main`; always branch (`feat/`, `fix/`) and open a PR.
- Never create a NEW PR when an existing PR for the work is open — push additional commits to that branch.
- Release order is strict: bump VERSION file -> commit -> tag. Never tag before the VERSION bump.
- Use single, non-compound shell commands for `gh` operations (no `&&` chains); if `gh pr merge` is blocked, fall back to the GitHub MCP merge tool.

## Verification

Before claiming a check is green, run the actual command and paste the output. `git ls-files` does not cover untracked files — use `pre-commit run --all-files`. After opening a PR, confirm CI actually triggered on the latest push before declaring done.

## Communication Style

Keep changes minimal and scoped. Do not add explanatory code comments for trivial or self-evident changes. Do not overwrite existing test files with Write — use Edit to append or modify tests.
