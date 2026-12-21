# ProxyLogs — NPM Log Viewer

A modern dashboard for the access and error logs that [Nginx Proxy Manager](https://nginxproxymanager.com/) (NPM) writes for each proxy host. It runs as a second container in the same Docker Compose project as NPM, reads the shared `/data` volume, and maps each log file back to its proxy host using NPM's own database. Login reuses your existing NPM credentials.

Nothing is sent anywhere. Geolocation uses a bundled offline database, so the dashboard makes no outbound calls.

## What you get

- **Overview**: requests over time (stacked by status class), unique visitors, bandwidth, error rate, success rate, status-code donut, HTTP methods, top paths, top clients, top referrers, top user agents, and a top-countries breakdown.
- **Hosts**: per proxy host traffic, visitors, errors, error rate, bandwidth, and share of total. Click a host to drill the whole dashboard into it.
- **World**: an offline choropleth of requests by country with a ranked breakdown; click a country to filter everything by it.
- **Access logs**: searchable, filterable, paginated raw entries.
- **Errors**: parsed `error.log` entries grouped by host with client, request, and upstream context.
- **Threats**: background detection of suspicious activity (scanning, brute force, exploit probing, injection payloads, hacking-tool agents, flooding, cross-host scanning, fuzzing, and more), with severities you can tune in the UI and optional email alerts.
- **Bans**: a block list of IPs/CIDRs enforced via an nginx `deny` snippet, with manual and automatic banning.
- **Live tail**: real-time stream of new requests and errors over Server-Sent Events.
- **Pulse**: an animated, real-time picture of traffic. Each request flies as a glowing comet from its client lane into the host node it hit, colour-coded by status class, with a rolling spectrogram, live req/min, error-rate, client and bandwidth counters, and a demo mode for quiet hours. Honours `prefers-reduced-motion`.
- Filter everything by time range, proxy host, status class, method, and path search.

## How it works

```
NPM container                     Log Viewer container
  /data/logs/*.log      ─ ro ─►     ingest (tail + parse) ─► /state/logviewer.sqlite
  /data/database.sqlite ─ ro ─►     host map + auth                    │
                                    Fastify API + React UI ◄───────────┘
```

- The NPM `data` volume is mounted **read-only**. The viewer never writes to NPM's files.
- Parsed log rows live in the viewer's **own** SQLite database on a separate writable `/state` volume.
- Log files are read incrementally with a persisted byte offset and inode per file, so restarts resume cleanly and NPM's log rotation is handled without gaps or duplicates.
- The proxy-host list is refreshed from NPM's database every 60 seconds, so new or renamed hosts appear without a restart.

### Parsing

NPM's default `proxy` and `standard` log formats are both supported. If you have customised NPM's log format, lines that do not match are skipped rather than mis-parsed.

### Authentication

Login verifies the email and password against NPM's `user` and `auth` tables using the same bcrypt hash NPM stores. Disabled and deleted users are rejected. The NPM database is opened read-only. On success the viewer issues its own signed, HTTP-only session cookie.

If NPM ever changes its database schema, the only code that needs updating is `server/src/npm/npmDb.ts`.

## Deploy

### Container image

Prebuilt multi-arch images (amd64 + arm64) are published to Docker Hub by CI, so you can pull instead of build:

```sh
docker pull rorydavidson/npm-logviewer:latest
```

Use it in compose with `image: rorydavidson/npm-logviewer:latest` instead of `build:`. Tags: `latest` (default branch), `X.Y.Z` and `X.Y` (on version tags), and a short commit SHA.

To publish from your own fork, add these in the GitHub repo settings:

- **Secrets**: `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (a Docker Hub access token).
- **Variable** (optional): `DOCKERHUB_IMAGE` to set the image name, e.g. `yourname/npm-logviewer`. If unset, it defaults to `<github-owner>/<repo>`.

The workflow ([.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml)) runs the tests, then builds and pushes on every push to `main`, on `v*.*.*` tags, and on manual dispatch.

### Mount points (the part that matters)

| Container path | Mode | What it is |
| --- | --- | --- |
| `/data` | read-only | The **same** volume source NPM mounts at its `/data`. Gives access to `/data/logs` and `/data/database.sqlite`. |
| `/state` | read-write | A separate volume for the viewer's own parsed-log database. |

The `/data` source must point at the exact same host path (or named volume) that your NPM service uses, otherwise the viewer sees no logs.

### Steps

1. Clone this repo next to your NPM compose file (or build and push the image).
2. Add the `logviewer` service from [`docker-compose.snippet.yml`](docker-compose.snippet.yml) into your existing NPM compose, adjusting `./data` and the `depends_on` service name to match yours.
3. Create a `.env` with a strong secret:
   ```sh
   echo "LOGVIEWER_SECRET=$(openssl rand -hex 32)" >> .env
   ```
4. `docker compose up -d --build logviewer`
5. (Recommended) Add a proxy host in NPM pointing a domain at `logviewer:8090`, enable SSL, and set `SECURE_COOKIE=true`. Then remove the published port so the viewer is only reachable through NPM.

A complete worked example, including NPM itself, is in [`docker-compose.example.yml`](docker-compose.example.yml).

## Configuration

All via environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `NPM_DATA` | `/data` | Root of the mounted NPM data volume. |
| `LOGS_DIR` | `$NPM_DATA/logs` | Override the logs directory. |
| `NPM_DB` | `$NPM_DATA/database.sqlite` | Override the NPM database path. |
| `STATE_DB` | `/state/logviewer.sqlite` | Where the viewer stores parsed rows. |
| `BACKFILL_DAYS` | `14` | Days of existing logs to index on first boot, and the retention window. |
| `SESSION_SECRET` | _(required in prod)_ | Secret for signing session cookies. Generate your own with `openssl rand -hex 32`. The container refuses to start if it is missing, under 16 characters, or still an example placeholder — a secret published in these docs would let anyone forge a login session. |
| `SESSION_TTL` | `43200` | Session lifetime in seconds (12h). |
| `SECURE_COOKIE` | `false` | Set `true` when served over HTTPS. |
| `PORT` | `8090` | HTTP port. |
| `PUID` / `PGID` | `1000` | User the app runs as. Set both to `0` if NPM's `/data` files are only readable by root, or if you see "unable to open database file". |
| `RESEND_API_KEY` | _(empty)_ | Resend API key. When set, the Threats tab can email alerts. Empty disables sending. |
| `ALERT_FROM` | `ProxyLogs <onboarding@resend.dev>` | From address for alert emails. Must be a sender verified in your Resend account (the `onboarding@resend.dev` default only delivers to your own Resend login email). |
| `SITE_URL` | _(empty)_ | Public base URL of the dashboard (e.g. `https://logs.example.com`). Used to add clickable deep links in alert emails. |
| `TRUST_PROXY` | `loopback,linklocal,uniquelocal` | Which proxies may set `X-Forwarded-For`, so the login rate limiter sees the real client IP. The default trusts private addresses, which covers NPM on a Docker network. Narrow it to NPM's network (e.g. `172.18.0.0/16`) if you like, or set `false` if the app is exposed directly with no proxy. `true` is treated as the default; trusting every hop would let clients spoof their IP. |
| `LOGIN_MAX_ATTEMPTS` | `10` | Failed logins per IP allowed within the window before throttling. |
| `LOGIN_WINDOW_MINUTES` | `15` | Login throttle window. |
| `NGINX_CUSTOM_DIR` | `$NPM_DATA/nginx/custom` | Where the ban `deny` snippet is written. Must be NPM's custom-config dir, mounted read-write. |
| `NPM_CONTAINER` | _(empty)_ | NPM container name. Set it (and provide a filtered Docker socket, see [Making bans take effect](#making-bans-take-effect)) to reload nginx automatically when bans change. |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Docker socket path, used only to reload nginx in the NPM container. Point it at the `docker-proxy` socket, not the host's. |

### Health check

`GET /api/health` returns `{"ok":true}` and needs no authentication, so uptime
monitors and orchestrators can probe it. The image declares a `HEALTHCHECK`
against it, which is what makes `restart: unless-stopped` useful when the
process wedges rather than exits.

### Geolocation data

Geolocation is offline, from the GeoLite snapshot bundled with `geoip-lite`.
That snapshot is frozen at the library's own publish date and ages badly as
addresses get reassigned between countries. To build an image with fresh data,
supply a free [MaxMind licence key](https://www.maxmind.com/en/geolite2/signup)
as a build secret:

```bash
MAXMIND_LICENSE_KEY=xxxx docker build --secret id=maxmind_license_key,env=MAXMIND_LICENSE_KEY -t npm-logviewer .
```

The key is mounted only for that build step and never ends up in a layer.
Without one the build still works and falls back to the bundled data. The boot
log reports `geoipDataWritten`, which is the refresh date when a key was used
and otherwise just the image build date.

### Troubleshooting

**`unable to open database file` on startup** — the `/state` volume is not writable
by the app's user. The entrypoint chowns it automatically; if it persists (e.g. a
bind mount with locked-down ownership), set `PUID=0` and `PGID=0` in compose.

**Empty dashboard / cannot read logs** — the app's user cannot read NPM's `/data`.
NPM runs as root, so its files may be root-only. Set `PUID=0` `PGID=0` to match.

**Bans not enforced / "permission denied" writing `proxylogs-bans.conf`** — the
app's user cannot write NPM's `nginx/custom` directory (it is root-owned). Run the
container as root with `PUID=0` and `PGID=0` (you likely need this to read NPM's
`/data` anyway), or fix ownership of the mounted custom directory. The Bans tab
shows a banner when it cannot write the file.

**Alert emails say "SITE_URL is not set"** — a value in `.env` is only used for
`${...}` interpolation in compose; it is not passed into the container by itself.
Make sure the `logviewer` service forwards it, e.g. `SITE_URL: ${SITE_URL}` (or a
literal `SITE_URL: https://logs.example.com`) under `environment:`, then recreate
the container. The startup log prints the `siteUrl` it actually loaded.

## Development

Backend and frontend are separate packages.

```sh
# Backend (needs Node 24+ for the built-in node:sqlite module)
cd server
npm install
NPM_DATA=/path/to/npm/data STATE_DB=./state/dev.sqlite SESSION_SECRET=dev-secret npm run dev

# Frontend (proxies /api to localhost:8090)
cd web
npm install
npm run dev
```

Tests:

```sh
cd server && npm test     # parser, analytics, auth, session, NPM DB, networks, threats, security
```

## Behind Cloudflare (or any reverse proxy): logging the real visitor IP

If your sites are proxied through Cloudflare, NPM logs the **Cloudflare edge IP** as the client (`$remote_addr`), not the actual visitor. Geolocation of those edge IPs is meaningless, so the viewer detects Cloudflare's ranges (and private/Docker ranges) and leaves them off the world map rather than mislocating them.

To get accurate visitor geolocation, tell NPM to trust Cloudflare and use the real client IP. This rewrites `$remote_addr` to the visitor before it is logged, so the **default log format keeps working** and the viewer picks up real IPs automatically.

In NPM, edit the proxy host → **Advanced** tab → **Custom Nginx Configuration**, and add:

```nginx
# Trust Cloudflare and use the real visitor IP (https://www.cloudflare.com/ips)
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
set_real_ip_from 103.31.4.0/22;
set_real_ip_from 141.101.64.0/18;
set_real_ip_from 108.162.192.0/18;
set_real_ip_from 190.93.240.0/20;
set_real_ip_from 188.114.96.0/20;
set_real_ip_from 197.234.240.0/22;
set_real_ip_from 198.41.128.0/17;
set_real_ip_from 162.158.0.0/15;
set_real_ip_from 104.16.0.0/13;
set_real_ip_from 104.24.0.0/14;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 131.0.72.0/22;
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2606:4700::/32;
set_real_ip_from 2803:f800::/32;
set_real_ip_from 2405:b500::/32;
set_real_ip_from 2405:8100::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2c0f:f248::/32;

real_ip_header CF-Connecting-IP;
real_ip_recursive on;
```

Apply it, then new requests will log the visitor IP. Existing rows keep their old (wrong) location until they age out of `BACKFILL_DAYS`; to clear them immediately, remove the `logviewer-state` volume and restart so logs are re-ingested.

## Threat detection and alerts

The **Threats** tab runs a set of detectors over a rolling window (default 10 minutes) every minute, in the background, even when nobody is looking. Each finding has a tunable severity. Detectors include:

- 404 scanning, path fuzzing, and cross-host scanning by a single client
- auth brute force (repeated 401/403)
- login floods (many POSTs to login endpoints, for apps that answer a failed login with 200)
- requests for known exploit paths (`.env`, `.git`, `wp-login`, phpMyAdmin, Laravel Ignition, Fortinet/Cisco/F5 appliance endpoints, exposed Docker API, …)
- SQLi / XSS / path-traversal / command-injection payloads in the URL, including cloud-metadata SSRF
- exploit payloads hidden in the user agent or referer (Log4Shell `${jndi:`, Shellshock, script tags)
- hacking-tool user agents (sqlmap, nikto, nuclei, ffuf, masscan, …)
- open-proxy probing (absolute URLs in the request line)
- bursts of malformed or wrong-protocol requests (400/444/494/497)
- request floods, unusual HTTP methods, direct-IP probing, and 5xx surges

Everything is editable in the UI: enable/disable each rule, change its severity, adjust thresholds, and edit the match patterns for the pattern-based rules. Settings persist in the state database.

When an upgrade ships new default patterns for a rule you have already customised, they are appended to your list on startup. Patterns you removed yourself are not brought back. Patterns are SQL `LIKE` expressions, so `%` is always a wildcard; match decoded text (`php://`) rather than percent-encoded bytes (`%00`).

**IPv6 actors:** detection counts per actor, not per address. IPv6 clients rotate privacy addresses within their /64 prefix, so all addresses in one /64 are treated as a single actor. A scanner cannot dodge a threshold by rotating addresses, and your own devices are judged collectively rather than as a parade of strangers.

Each finding shows the attacker IP (with country flag) and the **proxy hosts it has been hitting**, with per-host counts. Click a target host, or **View logs →**, to jump straight to the matching access-log entries (pre-filtered by IP, time window, and optionally host).

**Exceptions:** add trusted IPs or CIDR ranges (e.g. your own address) so they are ignored by every rule. Both IPv4 and IPv6 ranges work; add your home delegated prefix (typically a /56 or /48) to cover every device on your network whatever address it rotates to. Use the **Trust IP** button on any finding (for IPv6 it trusts the whole /64), or edit the list in Settings. Existing findings for a newly trusted address are removed on the next cycle.

### Blocked files and paths

Some files are never served by anything you run (`*.php` on a stack with no PHP, `wp-trackback.php` without WordPress), so any request for them is hostile. List them under Threats → Settings → **Blocked files & paths**, one per line:

- `wp-trackback.php`: a file name, in any directory
- `*.php`: an extension, in any directory
- `/wp-admin/*`: a path from the root (`*` here matches anything, including `/`)

Matching is case-insensitive and applies to the path only, not the query string. Only letters, digits and `. _ - ~ / *` are accepted, so a pattern cannot inject nginx config.

Two switches, both off by default:

- **Block at nginx:** ProxyLogs writes `proxylogs-blocked-paths.conf` (a regex `location` returning 444) and includes it from `server_proxy.conf`, so it applies to **every proxy host** and the request never reaches your app. Only list paths none of your hosts use. If a host has its own regex `location` in its advanced config, that one can take precedence.
- **Ban immediately:** a client requesting a listed path is banned within seconds of the log line arriving, without waiting for the auto-ban score. These bans follow the same expiry and repeat-offender lengths as other auto-bans, but skip the good-history guard, since listing a path is an explicit decision that nothing legitimate asks for it. Exceptions, private and Cloudflare addresses are still never banned, and log lines older than the detection window are ignored.

Blocked requests are logged with status 444, so they also count towards the malformed-requests detector.

### Daily rule suggestions

Off by default; turn it on from the Threats tab or under Threats → Settings → **Daily rule suggestions**. Once a day ProxyLogs looks for attack paths that are hitting your hosts but that your rules do not catch yet, emails you a digest, and waits for you to approve each one. **Nothing changes until you accept a suggestion.**

It looks at the last 7 days of failed requests in three ways:

- **Trusted list:** the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) `restricted-files.data` list (Apache-2.0), about 600 files and folders no site should ever serve (`.dockerenv`, `.terraform/`, `.aws/`, …). A listed entry is suggested only if something has actually requested it from you. Unused entries are never suggested, so the list stays a reference and does not become hundreds of patterns.
- **Actively exploited CVEs:** CVEs that [CISA's KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) confirms are being exploited in the wild, matched with ProjectDiscovery's [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) (MIT) to get the request paths each exploit uses. About 540 CVEs have a template, giving over 400 distinct paths. As with the CRS list, a path is suggested only when something has requested it from you, and the suggestion lists the CVEs with links to NVD. Paths too generic to mean one exploit on their own (`/api/…`, `/login`, `/autodiscover`, `/index.php`, …) are left out. Templates are downloaded once and cached, up to 250 a day, so the first full download takes three daily runs. After that only newly listed CVEs are fetched.
- **Your own logs:** a path that at least 5 different clients asked for, that never succeeded on any host, and where at least 60% of those clients have already been banned for something else. Paths browsers commonly 404 on (`favicon.ico`, `robots.txt`, `.well-known/…`, `sitemap.xml`, …) are never suggested.

Safety checks on every suggestion:

- Anything that exists on one of your hosts is never suggested. That means it returned a success, a redirect, 401 (needs a login) or 405 (wrong method) in the last 14 days. 403 does not count, because that is what nginx sends banned clients.
- Paths your current rules already catch are ignored.
- A pattern you dismissed is never suggested again.

Accepting adds the pattern to **Known exploit paths**, so it raises findings and, with instant ban on, bans new requests for it within seconds.

The digest goes to the alert email, so it needs `RESEND_API_KEY`. It links to the Threats tab but cannot approve anything itself: mail security scanners open links in emails to check them, and an approve link would be "clicked" by them.

Network use: a few HTTPS requests a day, all to `raw.githubusercontent.com`: the CRS list, CISA's own copy of the KEV catalogue ([cisagov/kev-data](https://github.com/cisagov/kev-data)), the Nuclei index and new templates. ETags mean an unchanged list costs almost nothing. The URLs are fixed in the code and nothing about your instance is sent. If a fetch fails, the last good copy is used and the Threats tab says so.

### Email alerts (Resend)

1. Set `RESEND_API_KEY` (and optionally `ALERT_FROM`) in the container environment.
2. Set `SITE_URL` so the emails can include clickable links back to the dashboard.
3. In the Threats tab → **Settings**, set the alert email address, the minimum severity to alert on, a cooldown (to avoid repeat spam), and **how many findings** must appear in a cycle before an email is sent.
4. Use **Send test email** to confirm delivery.

When findings reach the chosen severity, ProxyLogs sends one bundled email per cycle (respecting the per-rule cooldown) via the Resend HTTP API. No alerting happens until both `RESEND_API_KEY` and an alert email are set.

**Concerted-attack threshold:** "Email only after N findings" lets you avoid noise from a single stray hit. Set it to `1` to be told about every qualifying threat, or higher to only be emailed when several findings fire together (a coordinated probe). 

**Deep links:** when `SITE_URL` is set, each email links to the Threats tab and, per finding, to the access logs pre-filtered to the offending IP and time window, so you can jump straight to the entry in question.

Alerts are sent as formatted **HTML** (with a plain-text fallback) and include, per finding: severity, rule, source IP and its location, the targeted proxy hosts with counts, hit count, detail, first/last seen, a sample request, and the deep link.

## Banning IPs

The **Bans** tab maintains a block list of IPs/CIDRs. ProxyLogs enforces it by writing an nginx `deny` snippet (`proxylogs-bans.conf`) into NPM's custom-config directory and ensuring NPM includes it in every proxy host. You can ban manually (the **Ban IP** button on a finding, or the Bans tab), or have it happen automatically.

**Auto-ban** (Threats → Settings → "Auto-ban attackers", on by default): an actor is banned when, within the detection window, it trips at least N distinct findings, the highest is at or above the chosen severity, **and** their combined severity score clears a bar (weights: low 1, medium 3, high 6, critical 10; default minimum 12). Two weak signals can never add up to a ban. Bare IPv6 targets are banned as their whole /64, since a single-address ban is evaded the moment the client rotates to its next privacy address; unbanning any address in the prefix removes that entry.

**Instant ban:** the pattern rules (known exploit paths, injection payloads, payloads in headers, hacking-tool user agents) each have an **Instant ban on match** switch. When it is on, a client is banned within seconds of a matching log line arriving (once it reaches the rule's threshold within the window), instead of waiting for the next detection pass and the score bar. Scanners tend to burst for a few seconds and then move to a new address, so this is what actually catches them. It is on by default for known exploit paths and payloads in headers, and off for injection and user agents, whose patterns are more likely to turn up in legitimate traffic. Instant bans need auto-ban to be on, and respect the exceptions and the good-history guard below.

> **Check your apps first:** the default exploit-path list includes paths a real app might use, such as `/config.json`, `/actuator` or `/solr/`. If one of your hosts serves any of them, remove that pattern (or turn instant ban off for the rule) before relying on it.

**Ban length and repeat offenders:** auto-bans expire. The first lasts 1 day, a repeat offence 7 days, then 30 days, and after that the ban is permanent (Threats → Settings → "Ban length by offence", in hours; leave it empty to make every auto-ban permanent). Offences are remembered for 90 days after the last one, and unbanning by hand wipes the record, on the basis that it was probably a false positive. Expiry keeps the deny list short: IPs used by scanners are often recycled cloud or residential addresses, and a list that only grows makes every request slower to check. Manual bans are permanent unless you pick a length when adding them; **Keep** on the Bans tab makes any expiring ban permanent.

Upgrading from a version without expiry: existing auto-bans are given a lifetime of 30 days from when they were made, with at least a day's grace, so a long-standing list shrinks over the following day or so rather than all at once. Manual bans are left permanent.

The Bans tab shows each ban's trigger, expiry, offence count and how many requests nginx has **turned away** from it since the ban (for single IPv4 addresses and IPv6 /64s), plus totals for the last 24 hours.

**Unbanning:** type an address into the box on the Bans tab and press **Unban**, or use **Unban** on a ban's row or on a finding. It finds the ban wherever it is in the list (a bare IPv6 address lifts its /64) and reloads nginx straight away, skipping the reload rate limit that batches automatic bans. The message says whether nginx has actually reloaded, so "applies now" means the client is already let through. If the address has no ban of its own but sits inside a range ban, you are told which range, with an option to lift it too.

An unban sticks: auto-ban and instant ban ignore anything the client sent before it, including the 403s nginx returned while it was banned, so it is not banned again on the next detection pass. Fresh misbehaviour after the unban still counts. To exempt an address for good, add it to the exceptions instead. Banning it again by hand cancels the unban.

Several safeguards mean it will not lock you (or legitimate visitors) out:

- Trusted (exception-list) and private addresses are never banned. Add your own IP or home prefix to the exceptions for a hard guarantee.
- **Good-history guard:** an actor with a meaningful record of mostly-successful requests in the day before the detection window (a household device, an integration with an expired token) is never auto-banned. Only prior behaviour counts, so an in-progress flood of 200s cannot vouch for itself. The finding still appears, with the skip logged, so you can ban manually if it really is hostile.
- Cloudflare edge IPs never generate findings or bans (see the Cloudflare section).

### Making bans take effect

1. **Mount NPM's custom dir read-write** so ProxyLogs can write the snippet. Keep `/data` read-only and add a narrow read-write mount just for the custom dir:
   ```yaml
       volumes:
         - ./data:/data:ro
         - ./data/nginx/custom:/data/nginx/custom:rw
         - logviewer-state:/state
   ```
2. **Reload nginx** so new bans apply. Either:
   - **Automatic** — set `NPM_CONTAINER` (your NPM service's container name) and give ProxyLogs a *filtered* Docker socket, and it reloads nginx itself on every change. Use the `docker-proxy` service from [`docker-compose.example.yml`](docker-compose.example.yml): it allows only listing containers and running `nginx -s reload`, and refuses everything else. Then point ProxyLogs at it:
     ```yaml
         environment:
           NPM_CONTAINER: npm-app
           DOCKER_SOCKET: /run/docker-proxy/docker.sock
         volumes:
           - docker-proxy-socket:/run/docker-proxy
     ```
     Do not mount the real `/var/run/docker.sock` into ProxyLogs. Full Docker API access is equivalent to root on the host, so any bug in the viewer would become a host compromise. Even through the proxy, exec access lets ProxyLogs run commands inside the NPM container, so keep the proxy if you enable this.
   - **Manual / passive** — leave it off; bans are written to the file and apply on NPM's next reload or restart. The Bans tab shows which mode is active.

**Reload safety:** every reload runs `nginx -t` first. If the test fails because of a ProxyLogs snippet, that snippet is put back to the last version nginx accepted and the rejected one is not written again, so a bad file can never stop NPM from starting on its next restart. If the test fails for some other reason (your own custom config), ProxyLogs leaves nginx running its current config and shows nginx's error on the Bans tab. Reloads are also rate-limited to one every 15 seconds: each reload starts fresh nginx workers while the old ones drain, so reloading on every single ban during a sustained attack piles up memory. Bans made inside that gap go out together with the next reload. The existing `docker-proxy` allowlist already covers this; no new Docker API access is needed.

ProxyLogs reconciles the deny file with the full ban list on startup and every few minutes, so if a write ever fails (e.g. a permission problem) the file is brought back in sync automatically once the cause is fixed. You can also force it immediately with **Retry now** on the Bans tab. The reconcile is a no-op (no nginx reload) when the file already matches.

> **Behind Cloudflare:** bans match nginx's `$remote_addr`. Unless you have configured NPM to use the real client IP (see the Cloudflare section above), that is the Cloudflare edge IP, so banning would block the CDN, not the visitor. Configure real-IP first for meaningful bans.

## Security

The viewer is built to sit on the public internet behind NPM, so it ships with sensible defaults:

- **Authentication** on every API route and page, reusing NPM's credentials (bcrypt verified, NPM DB opened read-only). Constant-time comparison and a dummy hash avoid user-enumeration via timing.
- **Sessions** are signed (HMAC-SHA256), HTTP-only cookies with `SameSite=Strict`. Logging out ends all of that user's sessions on every device, and disabling or deleting the user in NPM cuts off their dashboard access within a minute. Set `SECURE_COOKIE=true` behind HTTPS to add the `Secure` flag and enable HSTS. The app refuses to start in production on a missing, short, or placeholder `SESSION_SECRET`, since anyone knowing the signing key can mint a valid session.
- **Login rate limiting** per client IP (`LOGIN_MAX_ATTEMPTS` / `LOGIN_WINDOW_MINUTES`) to blunt brute force. `TRUST_PROXY` trusts only private-network proxies such as NPM, so the limit keys on the real visitor and a client cannot dodge it by sending its own `X-Forwarded-For`.
- **Security headers** on every response: a locked-down same-origin Content-Security-Policy, `X-Frame-Options: DENY` and `frame-ancestors 'none'` (clickjacking), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and HSTS when served over HTTPS.
- **Same-origin only** — no CORS is enabled, so other sites cannot read the API from a browser.
- **CSRF protection** — state-changing API requests are refused unless the browser marks them as same-origin (`Sec-Fetch-Site`, or `Origin` on older browsers). SameSite cookies alone would not stop this, because the other hosts NPM proxies usually share the dashboard's parent domain.
- **Not indexable** — ships a `robots.txt` that disallows everything plus a `noindex` meta tag, so the dashboard stays out of search engines.
- **Read-only on NPM** — the NPM database is opened read-only and `/data` is mounted read-only; the viewer only ever writes to its own `/state` database.
- **Input handling** — all SQL uses bound parameters; the threat-config endpoint clamps and whitelists its input. The container runs as a non-root user.

For defence in depth, you can also put the viewer behind an NPM Access List (HTTP basic) or your SSO, and only expose it over HTTPS.

## Notes and trade-offs

- **Geo accuracy** is city-level at best and comes from the bundled GeoLite data; treat it as indicative. The country breakdown is the primary geo view by design, to avoid shipping external map tiles. Cloudflare and private/Docker IPs are excluded from geolocation (see above).
- **Response time** is not charted because NPM's default log format does not record `$request_time`. Bandwidth and status are used as the health signals instead.
- The parsed-log database grows with traffic; `BACKFILL_DAYS` doubles as a daily retention window so it stays bounded.
- Requires **Node 24+** at runtime for the built-in `node:sqlite` module. There are no native modules to compile.

## Performance impact on NPM

Under normal use the impact on NPM is negligible: ProxyLogs reads `/data` and NPM's database read-only on its own connection, and all parsing/queries run in its own container. Things to be aware of over time:

- **Ban list size.** Bans become nginx `deny` rules, which nginx checks per request. A few hundred entries is invisible; tens of thousands (from aggressive long-running auto-ban) add a small per-request cost and slow config reloads. Prefer banning CIDRs over many single IPs, and periodically prune stale bans. Auto-ban is conservative by default (critical severity, multiple findings, and a combined-score bar) and bans IPv6 attackers as one /64 entry rather than one entry per rotating address, which keeps the list small.
- **nginx reloads.** Ban changes trigger an `nginx -s reload` only when automatic reload is enabled. ProxyLogs batches all of a detection cycle's bans into a single reload, and skips the reload entirely when the rule file is unchanged, so even under sustained attack it reloads at most once per cycle.
- **Disk.** The parsed-log database grows with traffic but is capped by `BACKFILL_DAYS` (daily prune). It shares the host disk with NPM, so size `BACKFILL_DAYS` to your retention needs and disk.

## Built with

- Backend: [Fastify](https://fastify.dev/), Node's built-in `node:sqlite`, [geoip-lite](https://github.com/geoip-lite/node-geoip) (offline geolocation), [bcryptjs](https://github.com/dcodeIO/bcrypt.js), [chokidar](https://github.com/paulmillr/chokidar).
- Frontend: [React](https://react.dev/), [Vite](https://vitejs.dev/), [Tailwind CSS](https://tailwindcss.com/), [Recharts](https://recharts.org/), [react-svg-worldmap](https://github.com/MarcoRapaccini/react-svg-worldmap).
- Email alerts via the [Resend](https://resend.com/) HTTP API.

## Thanks

Huge thanks to **[Jamie Curnow (jc21)](https://github.com/jc21)** and the contributors behind [Nginx Proxy Manager](https://nginxproxymanager.com/). NPM does the hard work of running the proxy and writing these logs; this project is just a friendly window onto them. If you find NPM useful, consider [supporting it](https://nginxproxymanager.com/).

This is an independent, unofficial companion tool and is not affiliated with or endorsed by the Nginx Proxy Manager project.

## Licence

MIT — see [LICENSE](LICENSE).
