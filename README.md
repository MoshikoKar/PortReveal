<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/portreveal-lockup-dark.png">
    <img src="docs/brand/portreveal-lockup-light.png" alt="PortReveal - Network discovery" width="440">
  </picture>
</p>

# PortReveal

Continuous network discovery, service inventory, and change detection for internal
networks. Nmap does the scanning; this app orchestrates it, stores normalized
results, compares scans, shows a dashboard, and can email a daily change summary.

It is **not** a vulnerability scanner, EDR, SIEM, CMDB, or performance monitor.
No exploits, brute force, authentication attempts, or intrusive NSE scripts are run.

| | Development | Production (Windows host) | Production (Linux Docker) |
|---|---|---|---|
| Start | `npm install && npm run setup` then Playwright Chromium, then `npm run dev` | `.\scripts\run.ps1 -Mode production -Background` | `docker compose up -d` |
| Database | SQLite `./data/dev.db` | PostgreSQL (Compose `db` only) | PostgreSQL (container) |
| Scanner | mock (default) or local nmap | host nmap + Npcap | nmap in the app image |
| Docker | not required | Postgres only | app + db |

## Description

PortReveal is for operators who need a clear answer to: *what is on the
network, what does each device expose, and what changed since the last scan?*

Use it on a machine that can see the LAN you care about. Development defaults to
a safe mock scanner (no network traffic). Production uses real nmap with fixed
argument profiles - the UI and API never accept raw nmap options.

## Installation

Requirements: **Node.js 20.19+** and **Python 3.10–3.14** on `PATH` (3.15+ is skipped
until wheels catch up). Nmap is optional in development (required for real scans).
On Windows, setup and the scanner also look under `Program Files\Nmap` when `nmap`
is installed but not yet on the shell `PATH`.

```bash
git clone https://github.com/MoshikoKar/PortReveal.git
cd PortReveal
npm install
npm run setup
npm run dev
```

`npm run setup` creates `.env` from `.env.example`, sets up `backend/.venv`,
installs Python dependencies, and migrates the database. On **Windows** it also
runs `scripts/install-capture-tools.ps1` (Playwright Chromium, ffmpeg via winget,
FreeRDP via Scoop) with soft-fail so missing optional tools do not block setup.
Skip that step with `npm run setup -- --skip-capture-tools` or
`NF_SKIP_CAPTURE_TOOLS=1`. Re-run tools alone with `npm run setup:capture-tools`.

Open **http://localhost:5173** and sign in with **admin / admin** (development
seed). The seed also creates the network *Mock Lab* (`10.99.0.0/24`) and queues a
baseline scan so the dashboard fills within seconds.

| Task | Command |
|---|---|
| Install | `npm install` + `npm run setup` (Windows also installs capture tools) |
| Capture tools only (Windows) | `npm run setup:capture-tools` |
| Configure | edit `.env` (safe defaults; created from `.env.example`) |
| Start both sides | `npm run dev` |
| Backend / frontend only | `npm run dev:backend` / `npm run dev:frontend` |
| Tests | `npm test` |
| Lint / type-check | `npm run lint` |
| Production frontend build | `npm run build` |
| Reset SQLite DB | stop the app, then `npm run db:reset` |
| Migrations | `npm run db:migrate` (also runs on every start) |
| Reset mock scenario | `npm run mock:reset` |

- Backend: FastAPI on `127.0.0.1:8000` (`uvicorn --reload`). Docs:
  http://localhost:8000/api/docs (disabled when `APP_ENV=production`)
- Frontend: Vite on `:5173`; `/api` is proxied to the backend
- Logs: terminal and `data/logs/app.log`

## Usage

### CLI and headless checks

```bash
npm install && npm test
npm run cli -- status
npm run cli -- scan --type standard --network "Mock Lab"
npm run cli -- scan --type full --targets 10.99.0.10
npm run cli -- create-user alice 'S3cret-pass' --role viewer
curl -s localhost:8000/api/health
```

To walk the first-run wizard instead of the seed:
`DEV_SEED=false npm run dev` with a fresh DB (`npm run db:reset`).

### Scanner modes

Set `SCANNER_MODE` in `.env`:

| Value | Behaviour |
|---|---|
| `mock` | Development default. Simulated results; no network traffic. UI shows a *SIMULATED DATA* banner. |
| `nmap` | Real scans via `NMAP_PATH` (default `nmap`). App still runs if nmap is missing (scanner *unavailable*). |
| `auto` | nmap when found, otherwise labelled mock. |

For real scans in development: install nmap, set `SCANNER_MODE=nmap`, restart
`npm run dev`. Without raw-socket privileges, nmap uses TCP connect probes (no
ARP/ICMP, no MACs). `NMAP_PRIVILEGED=true` (or root) enables full discovery.

**Scanning the PortReveal host itself.** A machine often cannot probe its own
address with raw packets (Windows/Npcap never loops them back; a bridged Docker
container has no L2 path to the host). When a target is one of the scanner's own
interface addresses, PortReveal probes it with TCP connect through the OS stack
instead (no OS detection for that host). If it still does not answer, the scan
notes say so and the miss does not count toward *Not detected*; the device shows
a *Scanner host* badge. Local interfaces are detected automatically. In a bridged
Docker container (Docker Desktop override) the host's LAN address is invisible,
so set `SCANNER_HOST_IPS` (comma-separated IPv4) to declare it.

Container reverse-DNS aliases (`host.docker.internal`, `*.containers.internal`)
are not stored as hostnames. A *Not detected* device whose IP is now held by a
more recently seen active device shows a *Superseded* badge with a link to that
device; such leftover records can be deleted from the device page.

**Mock scenario.** Mock results use the same orchestration and change pipeline as
real scans. Each completed network scan advances a fixed scenario (baseline →
port/service/IP/absence changes → quiet steps). Reset with `npm run mock:reset`.

### Web capture (optional)

Post-scan stills of remote UIs found in inventory: **HTTP(S)** (Playwright),
**RTSP** (ffmpeg), **RDP** (FreeRDP), and **VNC** (built-in RFB client; `vncsnapshot` optional fallback).
Galleries are split - **Web** (HTTP/RTSP) and **Remote** (RDP/VNC). Not an nmap
stage. Large jobs that hit endpoint or time limits queue a **continuation** for the
remaining hosts (numeric IP order) instead of dropping the same tail every run;
auto-queue after standard/full scans merges into a waiting job or splits by
`max_addresses`. HTTP(S)/RTSP capture always connects to the **device IP**;
inventory host names are Host header / TLS SNI only (tried when the bare IP
shows no usable page) and live links / stored URLs stay IP-based (`virtual_host`
holds the label). Redirects and screenshot fetches are followed only while they
stay on that device. Addresses outside configured network ranges are skipped
("out of scope") and never contacted; scan and capture target specs accept IPs,
ranges and CIDRs only (host names are refused, never resolved). Pages captured
through a host name before this pin are kept, flagged, and re-queued by IP. On
**Web**, services without a screenshot are listed separately (collapsed by default).
Auto-queue is under **Settings → Web capture**. Manual jobs from Device details,
Devices multi-select, or **Scans → Web captures**. On **Remote**, admins can
**Recapture remotes** (RDP/VNC inventory only) and filter **With screenshot** vs
**Open · no screenshot**.

App-discovery paths come from one or more lists chosen under **Settings → Web capture**
(built-in and/or stored *paths* lists, merged round-robin; admin only, audited). Path
lists longer than the discovery ceiling (500) can still be imported; only the first 500
entries are probe candidates. Upload or import from an `https://` URL:
`.txt`/`.lst`/`.list`/`.dic`, optionally `.gz`; UTF-8 text, one entry per line, `#`
comments ignored. Invalid lines are skipped and reported. Limits default to 10 MB /
50 MB uncompressed / 1,000,000 entries (`WORDLIST_*` in `.env`). URL imports refuse
private, loopback, link-local and metadata addresses (re-checked on every redirect) and
run only on an explicit click, never during scans.

| Target | Tool on `PATH` | Install |
|---|---|---|
| HTTP(S) screenshots | Playwright Chromium | Windows: included in `npm run setup` / `npm run setup:capture-tools`. Manual: `backend\.venv\Scripts\python.exe -m playwright install chromium` |
| RTSP stills / live MJPEG | `ffmpeg` | Windows: `npm run setup:capture-tools` (winget) or `winget install ffmpeg` then ensure the `bin` folder is on `PATH`. Linux: `sudo apt-get install -y ffmpeg`. **Preinstalled in Docker.** |
| VNC stills | None (built-in RFB client). `vncsnapshot`, if on `PATH`, is tried when the built-in client cannot read a server's framebuffer | Optional: `sudo apt-get install -y vncsnapshot` |
| RDP stills | `wfreerdp` / `sdl-freerdp` (Windows) or `xfreerdp` (Linux) | Windows: `npm run setup:capture-tools` (Scoop `freerdp-nightly` + `wfreerdp` shim). Official FreeRDP does not ship Windows release zips. Linux: `sudo apt-get install -y freerdp2-x11`. **Preinstalled in Docker.** |

Empty credentials only - no password guessing. RDP stills use FreeRDP `/sec:tls`
first so hosts **without NLA** yield a Shodan-style Windows logon-screen bitmap.
Hosts that **require NLA** never draw a desktop before CredSSP, so there is no
frame to capture (shown as auth required). VNC stills need no-auth RFB; password
VNC and non-RFB/`tcpwrapped` ports stay without a frame. Confirm tools with
`ffmpeg -version` and `wfreerdp /version` (or `sdl-freerdp` / `xfreerdp --version`),
then restart the app.

Any inventory port identified as **rtsp** is treated as a stream page; use
**Watch live** on the host preview for the server-side RTSP→MJPEG proxy.

### Domain scans (optional)

**Domains** inventories and monitors the subdomains of your domains: what an unprivileged
outside attacker can find, checked against your own authorized zone transfer (ground truth).
Same roles as scans: everyone can view, admins add domains, scan and look up.

Per domain: passive enumeration (subfinder) on/off, a wordlist for brute force (a *subdomains*
list from the Wordlists library, typed labels, or none; run with dnsx), zone transfer (AXFR) from
optional internal DNS servers, internal resolvers (default: this host's), public resolvers
(default `1.1.1.1`, `8.8.8.8`), a schedule (server-local time and days) and notes.

A scan: wildcard probes (random labels, both views) → subfinder → dnsx against the internal and
the public resolvers → authorized AXFR → an AXFR attempt against every public authoritative NS
from the scan host → every name resolved against both views (dnspython) → classification →
inventory, per-scan snapshot and diff → port scan of new addresses.

| Exposure / flag | Meaning |
|---|---|
| External / Internal / Both | Resolves on the public resolvers only / internal only / both (split DNS) |
| Internal (authorized) | Found only through the authorized zone transfer: an outsider did not find it |
| Internal name exposed | In the zone transfer, also visible publicly (passive sources or public DNS) while resolving to internal ranges |
| Private IP in public DNS | The public answer holds a private (RFC1918 / non-global) address |
| Internal network IP | The public answer holds a public address inside a configured network |
| Wildcard | Answer equals the domain's wildcard answer. Marked, never filtered |
| Zone transfer open | A public authoritative server answered AXFR from the scan host (critical) |

Hosting per address: inside a configured network (linked to its device), a private range you do
not manage, or external (ASN / provider from the local DB-IP database when present). Click a name
in the inventory for its detail page (current and per-scan DNS, addresses with open ports /
vulnerabilities, web captures, change events). Each name also shows the exposure / risk / combined
scores, open ports, vulnerabilities and web pages of the inventory devices on its addresses (from
their existing scans; "Not scanned yet" with **Port scan now** when none is linked), filterable and
sortable in the inventory; the domain list shows each domain's top combined score, high-risk names
and names with open ports. Device pages list domain names that resolve to
that host. **Lookup** resolves one host name inside a configured domain right now (also hosts
outside your networks), with **Add to inventory** and **Port scan now**; audit-logged.

- **Own queue.** Domain scans never use the network-scan worker; *Settings → Domain discovery*
  sets their concurrency (default 1), a DNS query rate limit for the whole scan (default 20/s),
  tool and scan time limits. A network scan always goes first. Cancel from the domain page.
- **New addresses → port scan.** Addresses not seen before for the domain are queued as one
  normal scan (profile from the same settings page), so results land in Devices / Ports /
  Vulnerabilities. Exclusions apply; private addresses outside every configured network are not
  probed; IPv4 only.
- **Changes and alerts.** New subdomain, subdomain gone, IP changed, exposure changed, internal
  name exposed, wildcard detected / removed and zone transfer open are change events (Changes page,
  recipient groups). Critical (immediate delivery, also for digest groups): internal name exposed,
  zone transfer open, a new external subdomain pointing inside a configured network, and
  internal → external exposure changes. Everything else waits for the group's digest (hourly for
  immediate groups); dedupe and quiet hours apply. The first scan of a domain is its baseline and
  reports only critical findings.
- **Optional API keys.** *Settings → Domain discovery*: VirusTotal, SecurityTrails, Shodan and one
  other subfinder provider. Stored encrypted, shown masked, never logged; written to a private
  provider-config file in the app data dir only while subfinder runs. Everything works without keys.
- **Retention.** Domain scan history and snapshots: 90 days by default (*Settings → Retention*).
- **Mock mode.** With `SCANNER_MODE=mock` (development default) domain scans are simulated: no
  tool runs and no DNS query leaves the machine.

| Tool | Used for | Install |
|---|---|---|
| `subfinder` (ProjectDiscovery) | Passive subdomain enumeration | Windows: `npm run setup:capture-tools` (winget/Scoop when they publish it, otherwise the pinned release, sha256-verified, into `data\tools\bin`). Linux: `npm run setup` (pinned release into `data/tools/bin`). **Preinstalled in Docker.** |
| `dnsx` (ProjectDiscovery) | Wordlist brute force | Same as subfinder |
| `dnspython` (Python package) | Dual-resolver lookups, AXFR | `npm run setup` (`backend/requirements.txt`) |

Pinned versions, URLs and sha256 sums live in `scripts/tools-manifest.json`; on a checksum
mismatch nothing is installed. A tool already on `PATH` or at `SUBFINDER_PATH` / `DNSX_PATH` is used
as is (set an absolute path, `.exe` on Windows, for a custom location). Manual install: download the
release zip from github.com/projectdiscovery, verify it, put `subfinder` / `dnsx` on `PATH`, restart.
Without them a domain scan still resolves known names and runs zone transfers; *Settings → System
health* shows found / version / path.

### Search

**Search** queries the stored inventory (nmap results and Web Capture metadata)
with Shodan-style `field:value` terms. Searching never sends traffic to the
network. The Devices search box accepts the same syntax.

- Terms separated by spaces must all match; `OR` (or `|`) and parentheses group;
  a leading `-` or `NOT` negates.
- Numbers: `port:22`, `port:1-1024`, `port:22,80,443`, `score:>=60`.
- Text: substring by default, `*` wildcards, `=` for exact, quotes for spaces
  (`network:"Office LAN"`). Times: `first_seen:<7d`, `last_seen:>30d`.
- A bare word matches IP, hostname, MAC, vendor, OS, tags, service, product,
  version and HTTP title.
- Port terms in one AND group must match the same service:
  `port:22 product:openssh` means OpenSSH on port 22.

```text
port:3389 net:10.0.0.0/8          RDP inside 10/8
tag:camera -zone:iot              cameras outside the IoT zone
http.login:true http.status:200   web login pages
has:tls ssl.cert.expired:true     expired TLS certificates
geo.mismatch:true                 public IP country outside the network's expected list
geo.country:AA                    observed public-IP country (ISO 3166-1 alpha-2)
geo.cdn:true                      observed public IP is a known CDN/anycast ASN
has:screenshot product:OpenSSH    hosts with a captured still
product:nginx -version:1.25*      nginx not on 1.25.x
score:>=60 new:7d                 high-exposure hosts first seen this week
before:2026-09-01 port:22         point-in-time (daily snapshots)
```

The full field list is under **Search → Show field reference** and
`GET /api/search/fields`. Pick a past date (**As of**) or use `before:YYYY-MM-DD`
to search the daily snapshots instead of current data.

Post-scan enrichment (open services only; no credential guessing) stores
searchable **banners**, **TLS cert** fields, SSH host keys, and **CPE** with
provenance (TCP only; previously stored SNMP sys\* data stays searchable). Web Capture also covers **RDP/VNC** stills when
FreeRDP is available (VNC needs no tool) and the service accepts empty auth; browser
VNC gateways (noVNC, Guacamole) are classified as `web-vnc`.

Rule-based **tags** and a **device type** (printer, camera, nas, hypervisor,
domain-controller, database, …) are recomputed after every scan and web
capture; admins can add or pin manual tags. Each device gets an **exposure
score** (0-100) with the factors behind it, weighted by the network **zone**.
Save a query as a **watch** (alert when a new host matches), **policy** (every
new match is a violation), or **monitor** (alert when a matching host changes);
alerts appear in the daily digest.

API (session cookie, or a read-only token from **Settings → API tokens** sent as
`Authorization: Bearer nf_…`; tokens allow GET only):

| Endpoint | Purpose |
|---|---|
| `GET /api/search?q=&view=hosts\|services&sort=&page=&page_size=&at=` | Results |
| `GET /api/search/facets?q=&facets=port,product,tag` | Value counts |
| `GET /api/search/count?q=` | Host and service counts |
| `GET /api/search/export?q=&format=csv\|ndjson` | Streaming export |
| `GET /api/search/fields` | Field reference |
| `GET /api/host/{ip}` | One host document (services, TLS, HTTP, screenshots) |
| `GET /api/reports/exposure` · `rare-services` · `version-skew` · `subnets` · `heatmap` | Reports |
| `/api/saved-searches` | Watches, policies, and monitors (CRUD) |
| `/api/cve-watchlist` | CVE watchlist (list; admin CRUD + bulk add) |
| `/api/webhooks` | Outbound event webhooks (admin) |
| `GET /api/events/stream` | SSE event feed |

```bash
npm run cli -- search "port:22 product:openssh"
curl -H "Authorization: Bearer $NF_TOKEN" "localhost:8000/api/search/export?q=tag:camera&format=csv"
curl -H "Authorization: Bearer $NF_TOKEN" "localhost:8000/api/host/10.0.0.5"
```

### Database

One SQLAlchemy model and one Alembic history for both engines.

- **SQLite (dev):** `DATABASE_URL=sqlite:///./data/dev.db` (repo-root relative).
  Disposable via `npm run db:reset`.
- **PostgreSQL (prod):** `DATABASE_URL=postgresql+psycopg://…` or
  `POSTGRES_HOST` / `PORT` / `DB` / `USER` / `PASSWORD` (Compose-friendly).
- **Naming exceptions:** `UserSession` intentionally maps to the concise plural
  table `sessions`, while append-only `AuditLog` intentionally maps to the
  singular table `audit_log`. Do not rename either without a staged migration
  plan that preserves existing data and foreign-key references.
- **PostgreSQL pooling:** each app process keeps 10 base connections and may open
  10 overflow connections, waits up to 30 seconds for a checkout, recycles
  connections after 30 minutes, and verifies connections before use. Size the
  database limit for `(pool_size + max_overflow) × app worker processes` plus
  migration and administrative connections.

Migrations run automatically at startup. GitHub Actions runs pytest and Ruff,
frontend typecheck/eslint, `npm run build`, and (separately) Alembic upgrade +
`alembic check` so regressions and model/migration drift fail the build.

### Production on Windows (host nmap)

Recommended when the scanner is a **Windows PC on the LAN** (Npc + Npcap).
Docker Desktop runs **Postgres only**; the app and nmap stay on the host.

Requirements: Node.js 20.19+, Python 3.10–3.14, nmap+Npc, Docker Desktop, and on
`PATH`: **ffmpeg** (RTSP) plus **FreeRDP** (`wfreerdp` / `sdl-freerdp`) if you
want RDP stills, and **subfinder** / **dnsx** for Domain scans (installed by
`npm run setup:capture-tools`; see [Domain scans](#domain-scans-optional)).
Nmap is also found under the usual Windows install dirs if `PATH` is stale after
a winget install. Copy `.env.production.example` → `.env.production` and set at
least `POSTGRES_PASSWORD` and `APP_SECRET_KEY`.

`npm run setup` (and production `run.ps1` when tools are missing) installs
Playwright Chromium, ffmpeg, and Scoop FreeRDP for the **same Windows user**
that runs the app:

```powershell
npm install
npm run setup
# or only capture tools:
npm run setup:capture-tools
ffmpeg -version
wfreerdp /version
```

| Task | Command |
|---|---|
| Start (foreground) | `.\scripts\run.ps1 -Mode production` or `npm start` |
| Start (background) | `.\scripts\run.ps1 -Mode production -Background` |
| Skip frontend rebuild | add `-SkipBuild` (ignored if `frontend/dist` is missing or still branded Network Finder) |
| Force restart | add `-ForceRestart` |
| Stop app (graceful, then forced) | `.\scripts\run.ps1 -Stop` or `npm run stop` |
| Stop app + Postgres | `.\scripts\run.ps1 -Stop -StopDb` |
| Dev via same script | `.\scripts\run.ps1 -Mode dev` or `npm run start:dev` |

Production start loads `.env.production`, starts Compose `db` only, cleans and
rebuilds the frontend when needed (stale pre-rebrand dist is forced), migrates, and
serves on `APP_PORT` (default **8081**). Background mode logs to
`data/logs/production.log` and reports ready only after the UI HTML responds
(not merely when the port is open).

The production host **supervises** uvicorn: app stderr is teed into the log without
killing the PowerShell process (a Windows PowerShell 5.1 pitfall with
`$ErrorActionPreference = Stop`), and if uvicorn or Docker Postgres exits
unexpectedly the script brings Postgres back up and restarts the app until you
`-Stop`. For boot/logon survival, also register Task Scheduler as noted in
`scripts/run.ps1`.

`-Stop` (and `-ForceRestart`) first asks the app to shut down gracefully by creating
`data/portreveal.stop` (and a no-restart marker so the supervisor does not
bring the app back); the app stops its scheduler, scan worker and web-capture
worker and exits. If it has not exited within 45 seconds (hung, or a build older than
this feature), the script force-stops the whole production process tree (hidden
`-Background` supervisors and their uvicorn children) and waits until `APP_PORT`
is free. A hard kill is safe for data: an interrupted scan or capture is marked
failed on the next start, its partial results are discarded, and queued jobs run
as normal (see [Availability and capacity](#availability-and-capacity)).

Set `LOG_FORMAT=json` for newline-delimited JSON application logs suitable for a
log collector; the default is human-readable `text`.

Open `http://localhost:8081` and complete the first-run wizard (admin → networks →
exclusions → schedule → SMTP → optional LDAP → recipients → baseline scan).

**Upgrade**

1. Take a backup set (`.\scripts\backup.ps1`) and record the current Git revision
   (`git rev-parse HEAD`) with the stamp.
2. `git pull`, `npm run setup` (venv / capture tools; migrates **dev SQLite** from `.env`
   only), then `.\scripts\run.ps1 -Mode production -ForceRestart` (starts Docker Postgres
   and runs Alembic against it - check `data/logs/production.log` if migrate fails).
3. Confirm `/api/health`, sign-in, and a smoke check of inventory before closing the
   window. Production migrations run automatically on start via `run.ps1`.

**Rollback (Windows):** stop the app (`.\scripts\run.ps1 -Stop`). If the new revision
applied a schema migration (or startup failed mid-migration), restore the matching
pre-upgrade backup set and check out the recorded prior revision, then start with
`-SkipBuild` in the foreground - see [docs/runbook/runbook.md](docs/runbook/runbook.md)
(Deployment rollback / Failed migration). If the failure was app-only and the database
schema did not change, `git checkout <prior-sha>` and restart is enough. Do **not** run
`alembic downgrade` against production.

**Task Scheduler** (same Windows user as Docker Desktop / Npcap):

1. Create Task → **Run only when user is logged on**
2. Trigger: At log on (optional 1-2 minute delay)
3. Action: `powershell.exe` with arguments:

```text
-NoProfile -ExecutionPolicy Bypass -File "<repo-root>\scripts\run.ps1" -Mode production -Background -SkipBuild
```

Set **Start in** to `<repo-root>`. Prefer **Do not start a new instance** if already
running.

This Task Scheduler setup is a convenience launcher, not a Windows service. It
does not start until that user logs on; a password/account change can invalidate
the task; Docker Desktop, Npcap, and Chromium must be available to the same user;
and sleep, logout, Windows Update, or a closed interactive session can interrupt
the app. A successful task launch also does not prove that Postgres or the API is
healthy, so monitor the health endpoint and `data/logs/production.log` separately.
For unattended 24×7 operation, prefer the Linux Docker Compose deployment on an
always-on host. If Windows is required, verify the task, Docker Desktop, and API
after every reboot.

### Production (Linux Docker Compose)

Linux Docker host with host networking (not Docker Desktop on Windows/macOS).
Allow build egress to `storage.googleapis.com:443` (Playwright Chromium),
`github.com` / `objects.githubusercontent.com:443` (pinned subfinder / dnsx releases) plus the
usual package indexes. Inbound TCP `APP_PORT` (default `8081`).

```bash
git clone https://github.com/MoshikoKar/PortReveal.git
cd PortReveal
cp .env.production.example .env
# Set POSTGRES_PASSWORD, APP_SECRET_KEY (openssl rand -hex 32), TZ, APP_PORT
docker compose up -d --build
docker compose ps
docker compose logs -f app
```

Compose provides PostgreSQL 16 (`pgdata`) and the app image (frontend + FastAPI +
nmap + Playwright Chromium + ffmpeg + FreeRDP + subfinder + dnsx) with host networking and
`NET_RAW` / `NET_ADMIN`. One app process only (queue + scheduler live inside it);
see [Availability and capacity](#availability-and-capacity).

`APP_SECRET_KEY` is required in production: the app refuses to start while it is
empty or still the example placeholder. Installs that previously ran without it
used a key generated into the app data volume (`/data/.secret_key`); copy that
file's contents into `APP_SECRET_KEY` so stored SMTP/LDAP passwords stay readable.

**Upgrade and image tags**

Compose builds `portreveal:latest`. Before each upgrade, keep a rollback handle:

```bash
./scripts/backup.sh                                          # Postgres + appdata + env + revision
docker tag portreveal:latest portreveal:previous     # keep last good image
git pull
SHA=$(git rev-parse --short HEAD)
docker compose build
docker tag portreveal:latest "portreveal:${SHA}"     # immutable release tag
docker compose up -d
# Confirm /api/health (JSON status ok), sign-in, smoke inventory
```

**Rollback (Linux):** stop the app (`docker compose stop app`). If a migration ran or
failed, restore the pre-upgrade backup set (Postgres + `appdata`) from the same stamp,
then retag and start the prior image:

```bash
docker tag portreveal:previous portreveal:latest
docker compose up -d --no-build app
```

If the schema did not change, retagging/starting `portreveal:previous` alone is
enough. Full restore steps and migration policy:
[docs/runbook/runbook.md](docs/runbook/runbook.md) (Deployment rollback / Failed migration). Do **not**
run `alembic downgrade` against production. Practice the path on a disposable host or
DB copy before you need it.

**HTTPS:** reverse-proxy to the app, set `COOKIE_SECURE=true` and
`FORWARDED_ALLOW_IPS` to the proxy IP. Production refuses to start with
`COOKIE_SECURE=false` unless `COOKIE_ALLOW_HTTP=true` (trusted plain-HTTP LAN only).

**Secrets:** keep them in `.env` / `.env.production` (never commit). Docker secrets
under `/run/secrets/<setting_name>` are also read. SMTP/LDAP passwords from the UI
are encrypted with `APP_SECRET_KEY` and never returned by the API.

**Backup.** A recoverable set is Postgres + app data (`appdata` / `data/`: web
captures and optional `.secret_key`) + the production env (`APP_SECRET_KEY`) +
the deployed Git revision. Without the matching secret, restored SMTP/LDAP
passwords cannot be decrypted.

| Target | RPO | RTO |
|---|---|---|
| Daily scheduled backup (default) | ≤ 24 hours | ≤ 2 hours (restore drill on a spare host) |

Schedule the script on the production host and copy each set **off-box**:

```bash
# Linux Docker Compose (cron example: 02:15 daily)
chmod +x scripts/backup.sh
./scripts/backup.sh
# 15 2 * * * cd /opt/PortReveal && ./scripts/backup.sh >> data/logs/backup.log 2>&1
```

```powershell
# Windows host production (Task Scheduler daily)
.\scripts\backup.ps1
# Keeps ./backups/<timestamp>/{postgres.dump,appdata.tar.gz,env.production,…} for KEEP_DAYS (default 14)
```

Manual one-shot (Linux) if you prefer not to use the script:

```bash
docker compose exec -T db pg_dump -U netfinder -d netfinder -Fc > postgres.dump
docker compose exec -T app tar czf - -C /data . > appdata.tar.gz
cp .env.production /secure/backup/location/
```

Restore steps, validation checklist, and quarterly restore drill:
[operations runbook - Backup set and restore](docs/runbook/runbook.md#backup-set-and-restore).

**Migrate inventory from dev to production** (ZIP export; users/settings/web-capture
screenshots are not included):

```bash
npm run cli -- export-data .\inventory.zip
# Linux Docker:
docker compose cp inventory.zip app:/tmp/inventory.zip
docker compose exec app python -m app.cli import-data /tmp/inventory.zip --yes
# Windows host production:
npm run cli -- import-data .\inventory.zip --yes
```

Also available under **Settings → Export / import** (admin). Import **replaces** inventory on
the target; keep environments on the same schema revision.

### Availability and capacity

**Single process by design.** One app process holds the scan queue, the scheduler,
and the web-capture worker. Several uvicorn workers may share one PostgreSQL database:
only the process holding a session advisory lock runs those background threads; others
serve HTTP and poll to take over if the owner dies. Full multi-replica HA (separate
hosts) is still a non-goal. The process remains a single point of failure, mitigated by:

- **Automatic restart:** `restart: unless-stopped` (Docker); on Windows, rerun the
  Task Scheduler task or `run.ps1`.
- **Restart recovery:** on start, scans and web captures that were running are marked
  failed ("Interrupted by an application restart") and their partial results are
  discarded, so inventory stays at the last completed scan. Queued jobs are kept and
  run normally. Covered by `backend/tests/test_ops.py`.
- **Monitoring:** watch `/api/live` (process up, no database check), `/api/health`
  (readiness: database reachable, `503` otherwise) and `/api/metrics` (below) from
  outside the host. The runbook explains which probe drives restarts and which drives paging.

**Metrics.** `GET /api/metrics` returns Prometheus text format: API requests and latency
by method, route template (`/api/devices/{uuid}`) and status, scans finished by type and
status, scan duration, scan and web-capture queue depth, devices by status, failed
enrichment probes (TLS, SSH, screenshot hash, OCR), webhook deliveries by outcome, and
login attempts refused by the failed-login lockout. Counters reset when the process
restarts. It requires authentication, so scrape it with a read-only API token
(Settings → API tokens):

```yaml
scrape_configs:
  - job_name: portreveal
    metrics_path: /api/metrics
    authorization: { credentials: nf_xxxxxxxx }   # API token
    static_configs: [{ targets: ["netfinder-host:8081"] }]
```

**Host sizing.** Work runs one scan at a time, with up to `parallelism` concurrent
nmap processes (Settings → Scanner tuning, default 4), plus one web-capture job using
up to `http_concurrency` HTTP probes and `screenshot_concurrency` headless Chromium
pages (defaults 3 and 1).

| Workload | CPU | RAM (app) | RAM (Postgres) | Disk |
|---|---|---|---|---|
| Up to a few /24s, default settings | 2 cores | 2 GB | 512 MB | 5 GB |
| /16 inventory, full-port scans, web capture (Compose defaults) | 4 cores | 3 GB | 1 GB | 20 GB |
| Parallelism 8-16, screenshot concurrency 2 | 8 cores | 6 GB | 2 GB | 40 GB+ |

Disk grows mainly with web-capture screenshots and event history, both bounded by the
retention period. Linux Compose enforces `APP_MEM_LIMIT` / `APP_CPUS` (defaults `3g` /
`4`) and `DB_MEM_LIMIT` / `DB_CPUS` (`1g` / `2`); raise them together with parallelism or
screenshot concurrency. An out-of-memory kill behaves like a crash: the restart policy
starts the app again and restart recovery applies.

### API

Integrations should call the versioned prefix `/api/v1/...`, which serves the
same routes as `/api/...`. Within v1, changes are additive only; a breaking change
ships as `/api/v2`. Status codes, PUT vs PATCH, action endpoints and paging are
described in [`docs/api/conventions.md`](docs/api/conventions.md). Every response carries
an `X-Request-Id` header, which also appears in JSON logs (`LOG_FORMAT=json`, recommended
for production).

### Outbound webhooks

Configure endpoints under **Settings → Notifications → Webhooks**. Delivery runs on a
background dispatcher with a small per-hook pool (scan / scheduler threads are never blocked;
one stuck endpoint does not delay others). Each POST is signed with `X-NF-Signature`
(HMAC-SHA256 hex of the raw body) when a secret is set, and is subject to an **8s whole-request
wall-clock deadline** (connect up to ~3s; the remainder may be spent on the response).

**Payload shapes**

| Case | Body |
|---|---|
| Single event | One event object: `{id, type, severity, ip, port, protocol, message, created_at, old_value, new_value, notify, ...}` |
| Multiple events | Batch envelope (≤50 events per POST; larger deliveries are split): `{"batch": true, "count": N, "events": [...]}` |
| CVE watchlist | Same batch envelope with `"matches"` instead of `"events"`, plus `"type": "cve_watch_match"` (see Settings → CVE Watchlist) |
| Send test | `{"id": 0, "type": "webhook_test", "test": true, ...}` |

By default only alert events (`notify=true`) are delivered; enable **Include record events**
on an endpoint to also receive `notify=false` rows. The General tab master switch must be on.

### Behaviour notes

**Scan profiles** (fixed argument lists):

| Profile | Role |
|---|---|
| Discovery | Host discovery (`-sn` + common probes; ARP on local segments) |
| Standard | Discovery, then `-Pn -sV --top-ports N` (default 3000) on live hosts |
| Full port | Discovery, then `-Pn -sV -p 1-65535` on live hosts (manual) |

Vulnerability matching uses CPE strings from service detection (`-sV`). A
**discovery** scan only finds live hosts - it does not collect product/version
data - so the Vulnerabilities page stays empty until a **standard** or **full**
scan (or Mock Lab baseline) has run against those hosts and the local CVE cache
is populated. First-time NVD/KEV/EPSS import runs in a background process
(Settings → Vulnerabilities); refreshing the UI does not cancel it.

Daily schedule (optional discovery then standard), daytime presence scans, and
correlated absence thresholds are configured under **Settings → Schedule**.
The daily schedule is deferred (within its catch-up window) while any scan is
still queued or running, so a long scan never stacks the next day's jobs.
Large CIDRs are chunked with bounded parallelism; failed/partial scans never
remove inventory. Discovery caps probe RTT, uses one retry, and bounds probe
rate (min and max) on both local and routed/VPN paths so silent ranges finish
without flooding a remote site - duration follows live hosts, not CIDR size.
Networks marked **Reached over VPN (site-to-site)** (Settings → Networks) use
the same remote discovery rates that finish a /16 in about an hour (~500-1000
probes/s at normal timing), force that routed profile even if a NIC looks
local, and drop "fast" timing so the tunnel never sees the 2000 probes/s
burst. Scanning is not slowed or disabled relative to a normal remote job.
Discovery uses ICMP/TCP (rate-capped ARP on local segments). No network-scan or
enrichment stage sends UDP (Domain scans send rate-limited DNS queries to the configured
resolvers only). Service detection runs `--version-light` and never
probes telephony signaling ports (H.323 1720, SCCP 2000/2443, CTI 2748, SIP
5060/5061), which can crash Cisco CUCM and similar call managers. Device identity prefers unique MAC, then IP, then same-network hostname rules (names never match across networks);
NetBIOS MACs are collected before matching when enabled; cross-network IP matches are refused without MAC continuity;
router ARP (SNMP) entries older than ten minutes are skipped when the agent exposes LastUpdated. Existing duplicate
device rows from before these rules are not auto-merged. History and compressed daily snapshots are retained
(default 365 days). What is stored, for how long, and how to remove it: [data and privacy](docs/data-and-privacy/data-and-privacy.md).

Layout overview:

```
backend/app/
  scanner/          NmapScanner + MockScanner, XML parser, NIC bind, status
  core/             runner, compare, identity, queue, scheduler, presence, web_capture,
                    domains (subdomain inventory: subfinder / dnsx / dnspython, own queue)
  api/              REST; auth/ sessions, CSRF, LDAP; alembic/ migrations
frontend/src/       React UI (Dashboard, Devices, Ports, Changes, Domains, Web, Scans, Settings)
scripts/            setup, dev runner, Windows production runner
docker/Dockerfile, docker-compose.yml
```

## Features

- Continuous discovery and service inventory via nmap (or labelled mock data)
- Change detection for devices, ports, services, versions, IP moves, and geo mismatches
- Inventory search (`field:value` queries, facets, export), tags, exposure scores, watches and reports
- CVE watchlist: subscribe to CVE IDs and alert immediately (in-app, optional email/webhooks) when they appear
- Optional expected-country geo check (DB-IP Lite, local MMDB; flags published public IPs outside the network's countries)
- Enrichment: banners, TLS certs, SNMP sys*, CPE provenance, SSH host keys, subnet heatmap
- SOC-style dashboard with devices, ports, changes, scans, and settings
- Daily categorized HTML email summary of pending changes; optional webhooks and SSE
- Optional web capture (HTTP / RTSP / RDP / VNC stills; live RTSP Watch)
- Domain scans: subdomain inventory (passive, wordlist, authorized AXFR), split-DNS exposure, wildcard marking, open zone-transfer check, change alerts
- Scheduled night scans plus daytime presence / correlated absence
- Admin / viewer roles, sessions, CSRF, optional LDAP, audit log
- CLI for status, scans, users, DB reset, and inventory import/export
- SQLite in development; PostgreSQL in production

## Tech Stack

- **Frontend:** React 19, React Router, TypeScript, Vite 7
- **Backend:** Python 3.10–3.14, FastAPI, Uvicorn, SQLAlchemy 2, Alembic, Pydantic
- **Database:** SQLite (dev) or PostgreSQL 16 (prod)
- **Scanner:** Nmap (production); MockScanner (development default)
- **Enrichment:** Playwright (Chromium), ffmpeg (RTSP), FreeRDP (RDP; optional on host, in Docker image), built-in RFB client (VNC)
- **Auth:** Argon2, server-side sessions, optional LDAP (`ldap3`)
- **Tooling:** Node.js 20.19+ workspaces, Ruff, pytest, Docker Compose

## Troubleshooting

For incident triage, database restore, secret rotation, and failed-migration
recovery, see the [operations runbook](docs/runbook/runbook.md).

| Symptom | Fix |
|---|---|
| Scanner unavailable / nmap missing | Install nmap or use `SCANNER_MODE=mock`. Preinstalled in the Docker app image. |
| Hosts found but no MACs | Unprivileged nmap. Docker: keep host networking + caps. Dev: root or mock. |
| `"unk0" is not an ethernet device` | Tunnel stole the LAN route; scanner auto-binds `-e` when a local ethernet overlaps. Restart after updates. |
| Standard/full scans report 0 ports (VPN on Windows) | Scanner passes `-e` and `-S` for the LAN NIC. Restart production and re-run Standard. |
| Background start OK but UI down | Check `data/logs/production.log`, Docker Desktop, and `APP_PORT`. Use `-ForceRestart` or foreground mode. |
| `{"ui":"Frontend not built..."}` on `APP_PORT` | Stale/orphan supervisor or wiped dist. `.\scripts\run.ps1 -Stop` then start again (rebuilds PortReveal UI). |
| Migration failure | Read `data/logs/app.log`. Dev: `npm run db:reset`. Prod: `docker compose logs db` and `POSTGRES_*`. |
| Port in use | Free it, or set `BACKEND_PORT` / `FRONTEND_PORT` (dev) or `APP_PORT` (prod). |
| Backend unavailable in Vite | Check `[backend]` output; `curl localhost:8000/api/health` should return `ok`. |
| Frontend not loading / old Network Finder brand | Production must rebuild `frontend/dist`. Run without `-SkipBuild`, or `-ForceRestart`. |
| `python -m venv` fails (Debian/Ubuntu) | `sudo apt-get install -y python3-venv`, then `npm run setup`. |
| Stale Python deps | `npm run setup -- --force` |
| Browser unavailable at capture time | Windows: `npm run setup:capture-tools` as the app user, then restart. Manual: `backend\.venv\Scripts\python.exe -m playwright install chromium`. |
| ffmpeg unavailable | Windows: `npm run setup:capture-tools` (fixes winget PATH). Confirm `ffmpeg -version`, then restart. Preinstalled in Docker. |
| freerdp unavailable | Windows: `npm run setup:capture-tools` (Scoop + `wfreerdp` shim from `sdl-freerdp`). Linux: `sudo apt-get install -y freerdp2-x11`. Confirm on `PATH`, then restart. Preinstalled in Docker. |
| subfinder / dnsx not installed (Domain scan notes, System health, `run.ps1` warning) | Windows: `npm run setup:capture-tools`. Linux: `npm run setup` (or `backend/.venv/bin/python scripts/install-dns-tools.py`). Installs into `data/tools/bin`; or set `SUBFINDER_PATH` / `DNSX_PATH` to an existing binary. Restart the app. Preinstalled in Docker. |
| "sha256 mismatch - NOT installed" during setup | The download did not match `scripts/tools-manifest.json` (proxy rewriting, corrupt or changed asset). Nothing was installed; retry, or install manually from the official release after verifying its checksum. |
| Domain scan finds nothing / only "Simulated results" | `SCANNER_MODE=mock` simulates domain scans. With real tools: check the internal / public resolvers on the domain and the DNS rate limit under Settings → Domain discovery. |
| Scan stuck after restart | In-flight scans are marked failed; start a new one. |
| App exits at start: `APP_SECRET_KEY must be set` | Production needs an explicit key. Set it in `.env.production` / `.env` (`openssl rand -hex 32`), or copy `data/.secret_key` from an earlier run to keep stored SMTP/LDAP passwords. |
| Login HTTP 429 | Wait out the login window (`LOGIN_WINDOW_MINUTES`, default 15). |
| Lost admin password | `npm run cli -- create-user rescue 'New-pass-123' --role admin` (Docker: `docker compose exec app python -m app.cli create-user …`). |

## Contributing

Pull requests are welcome. For substantial changes, open an issue first to discuss
the approach. Prefer matching existing patterns; run `npm test`, `npm run test:frontend`
and `npm run lint` before submitting.

### Testing

| Command | What runs | Needs |
|---|---|---|
| `npm test` | Backend pytest suite | Nothing beyond `npm run setup` |
| `npm run test:frontend` | Vitest unit tests in `frontend/src/**/*.test.ts` (fetch wrapper, scan dialog rules) | `npm install` |
| `npm run test:e2e` | Builds the frontend, then signs in and opens the dashboard and devices list in headless Chromium | `python -m playwright install chromium` once |

- **Offline by default.** Each backend test gets its own migrated SQLite database
  and the **mock scanner** (`SCANNER_MODE=mock`, no delay, no background workers;
  see `backend/tests/conftest.py`). No nmap, network access or real hosts are needed,
  and `npm test` never runs nmap. Run one file with
  `cd backend && .venv/Scripts/python -m pytest -q tests/test_api.py` (Linux/macOS:
  `.venv/bin/python`).
- **End-to-end.** The `e2e` test is excluded from `npm test`. CI runs it in its own job
  on every push and pull request.
- **Scan-command safety.** Anything that changes how an nmap or capture-tool command
  line is built (targets, scan settings, interface binding, extra ports) needs a test.
  `backend/tests/test_nmap_command_integrity.py` lists the invariants and links to every
  test that covers them. Add new cases there, or link to them from its docstring.
  Capture-tool argv (vncsnapshot, FreeRDP, ffmpeg) is covered in
  `backend/tests/test_web_capture_argv.py`; the built-in VNC (RFB) client is tested against
  a scripted local server in `backend/tests/test_vnc_rfb.py`.
- **Coverage.** CI prints a coverage summary and uploads `coverage.xml` as an artifact.
  It is not a gate yet. Locally: `cd backend && .venv/Scripts/python -m pytest --cov=app`.

## License

See [LICENSE](LICENSE). PortReveal is **free for non-commercial internal use**
(and personal non-commercial use). It is **not** open source: commercial use,
redistribution, or re-publishing as open source requires a separate written
agreement. Publication of this repo does not change those terms.

### Third-party tools (separate licenses)

This app orchestrates tools you install yourself (or that ship in the Docker
image). Those tools keep their own licenses - PortReveal’s grant does **not**
cover them. Comply with each vendor’s terms, especially for commercial deployments:

| Tool | Used for | License (verify upstream) |
|---|---|---|
| [Nmap](https://nmap.org/) | Network / port scanning | [Nmap Public Source License (NPSL)](https://nmap.org/npsl/) |
| [Npc](https://npcap.com/) (Windows) | Packet capture for privileged scans | Nmap/Npc terms; commercial use may need an OEM license |
| [PostgreSQL](https://www.postgresql.org/) | Production database | PostgreSQL License |
| [Playwright](https://playwright.dev/) / Chromium | HTTP(S) web-capture screenshots | Apache-2.0 / Chromium BSD-related |
| [FFmpeg](https://ffmpeg.org/) | RTSP stills and live MJPEG | LGPL/GPL (depends on build) |
| [FreeRDP](https://www.freerdp.com/) | RDP stills | Apache-2.0 |
| [subfinder](https://github.com/projectdiscovery/subfinder) (ProjectDiscovery) | Domain scans: passive subdomain enumeration | MIT |
| [dnsx](https://github.com/projectdiscovery/dnsx) (ProjectDiscovery) | Domain scans: wordlist brute force | MIT |
| [dnspython](https://www.dnspython.org/) | Domain scans: resolution, zone transfer | ISC |
| Node.js / Python packages | App runtime | See each package’s license metadata |

Development can run with `SCANNER_MODE=mock` (no Nmap). Production scanning needs
Nmap (and on Windows, usually Npcap). Web Capture tools are optional.
