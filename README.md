# Passenger v1.8

[![CI](https://github.com/KadirKayacan/Passenger/actions/workflows/ci.yml/badge.svg)](https://github.com/KadirKayacan/Passenger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Passenger** is a precision-first OSINT scanner for mapping where an e-mail address is registered and for extracting and assessing identity intelligence from confirmed accounts. It supports **6,200+ platform checks**. Developed by [@kadirkayacan](https://github.com/KadirKayacan).

- **422 e-mail-based modules** by default (438 including adult sites) — **436 unique e-mail platforms** after alias merging (420 by default):
  - **41 high-confidence native modules**, each live-tested with its own verification logic (the Flickr password-reset module is gated behind `--include-intrusive`).
  - **196 primary MailAccess modules** (MIT; 229 declarative specs: 137 new platforms + 59 updated checks for legacy `holehe` platforms + 33 fallbacks for native/user-scanner overlaps). Includes 131 XenForo forums, Steam, edX, Evernote, RocketReach, Femometer, My Period Tracker and more.
  - **167 default `user-scanner` community modules** (MIT, actively maintained; 183 including adult sites), loaded with conservative confidence.
  - **18 primary `holehe` legacy modules** (the other 59 legacy names are kept as fallback chains; low-confidence labels).
  - Same-name modules across packs now run as a **fallback chain** (`native → user-scanner → MailAccess → holehe`).
- **5,789 additional username-based platforms** (5,829 including adult) via `--usernames` or `passenger username` — indirect scanning with handles derived from the e-mail local part and discovered usernames. Combines `user-scanner` (2,274), the MailAccess validated username catalogue (1,314 new platforms) and the validated Maigret catalogue (2,201 new platforms; 2,216 entries verified live). Bundled catalogue packs load even without the optional `user-scanner` package.
- **Findings extraction:** confirmed accounts yield usernames, display names, phone hints, alternate e-mails, profile URLs, avatars, bios, locations, account dates, linked accounts and other account details in terminal, JSON, CSV, Markdown and HTML reports.
- **Domain intelligence:** RDAP registration date/registrar/DNSSEC plus DNS SPF, DMARC policy and nameserver records; flags young domains and missing/weak DMARC.
- **Assessment:** cross-platform correlations (same username/name/phone/avatar across sites), an explainable 0–100 exposure heuristic, confidence level and concrete recommendations.
- Unlimited **declarative JSON** and **Python plugin** extensibility.

> ⚠️ **Authorised use only:** Passenger is designed only for e-mail addresses you own or are explicitly authorised to investigate. It does not use credentials or log in; it politely queries publicly reachable "is this e-mail registered / available" endpoints. Intrusive checks that may send a password-reset e-mail (currently Flickr) are disabled unless `--include-intrusive` is explicitly passed. You are responsible for lawful use.

---

## Why Passenger?

Classic tools can present any failed request as "not registered", producing **false negatives** because of bot walls, captchas, rate limits or changed HTML. Passenger addresses this with a multi-layer accuracy model:

| Feature | What it does |
|---|---|
| **Four-state verdict** | `registered`, `not_registered`, `unknown`, `error`. Anything uncertain becomes `unknown` and is never turned into a negative. |
| **Confidence score** | Every result carries a 0–1 confidence and a `high / medium / low` label; the evidence field shows which signal was used. |
| **Independent verification (`--verify`)** | Every positive finding is checked again (with a module-specific verifier when available, otherwise by repeating the probe). Conflicts become `unknown / verification_conflict`. |
| **Control probe (on for positives by default)** | For every positive result, a random control address that is almost certainly unregistered is sent to the same site. If the site reports the control as registered too, the endpoint is a wildcard and the result becomes `unknown / control_failed`. `--control` also applies this to negatives; `--no-control-positives` disables it. |
| **Findings enrichment** | Metadata from confirmed accounts is parsed: usernames, names, phone/e-mail hints, profile links, avatars, bios, locations, dates, linked accounts and account details (status, follower counts, language/account type, etc.). |
| **Username pivot** | The e-mail local part, its canonical alias and discovered usernames are scanned across a 5,789-site username catalogue (indirect signal, reported separately). |
| **Platform alias merging** | Results for the same platform under different module names (`chess`/`chess_com`, `twitter`/`x`) are merged; no platform is reported twice. |
| **Complete default output** | Standard scans show registered, unknown (reason + detail) and not-registered results by default; shorten with `--only-used`, `--no-show-unknown`, `--no-all`. |
| **Domain intelligence** | RDAP registration data (registrar, creation/expiry dates, domain age, DNSSEC) and DNS security records (SPF, DMARC policy, nameservers). |
| **Correlation and assessment** | Counts how often the same username/name/phone/avatar repeats across platforms; produces an explainable 0–100 exposure score, identity-link strength and recommendations. |
| **Browser fingerprint impersonation** | Optional `curl_cffi` sessions to pass DataDome/Cloudflare TLS checks (CodePen, GitHub and similar sites). |
| **Optional breach check** | Have I Been Pwned query with `--breaches` when an API key is available. |
| **Polite HTTP engine** | Per-host concurrency limit, minimum interval + jitter, global concurrency, HTTP/2, retries, timeout, proxy and custom UA. |
| **Rich exports** | Colour terminal report, JSON, CSV, Markdown and a searchable/filterable standalone HTML report. |
| **Cache** | SQLite cache (e-mails stored only as hashed keys); transient failures/blocks are not cached. |

---

## Installation

```bash
git clone https://github.com/KadirKayacan/Passenger.git
cd Passenger
python3 -m venv .venv
.venv/bin/pip install -e ".[all,dev]"        # native + user-scanner + holehe + curl_cffi + tests
# Native-only installation:
.venv/bin/pip install -e .                   # 41 native modules, no optional packs required
ln -sf "$PWD/.venv/bin/passenger" ~/.local/bin/passenger
passenger version
```

Optional extras:

| Extra | Contents |
|---|---|
| `pip install -e ".[userscanner]"` | `user-scanner` + `curl_cffi` (e-mail + username community catalogue + browser impersonation) |
| `pip install -e ".[holehe]"` | `holehe` (77 legacy modules: 18 primary + 59 fallbacks) |
| `pip install -e ".[all]"` | Everything (438 e-mail modules; MailAccess/Maigret username catalogues are bundled) |

---

## Quick usage

```bash
# Full scan (native + MailAccess + user-scanner + holehe) — shows all result sections
passenger scan user@example.com

# Only confirmed accounts (short view)
passenger user@example.com --only-used

# Hide unknown / negative sections from the default full report
passenger user@example.com --no-show-unknown --no-all

# Maximum accuracy: verify positives + negatives + control probes + retries
passenger user@example.com --paranoid --only-used

# Reports (format inferred from the extension)
passenger user@example.com -o report.html
passenger user@example.com -o report.json --html report.html --csv report.csv --md report.md

# Native-only modules (highest confidence, fastest)
passenger user@example.com --source native --paranoid --only-used

# Community pack only
passenger user@example.com --source userscanner --only-used
passenger user@example.com --source native,userscanner --only-used

# HIBP breach check
HIBP_API_KEY=xxx passenger user@example.com --breaches --only-used

# Gmail alias variants (dots / plus addressing)
passenger "first.last+shopping@gmail.com" --aliases --only-used

# Specific sites / categories
passenger user@example.com --sites instagram,pinterest,github,envato,codecademy --show-unknown
passenger user@example.com --categories social,development,identity,creator
passenger user@example.com --include-adult          # adult sites excluded by default

# Username pivot (5,789 extra platforms; indirect signal, separate section)
passenger scan user@example.com --usernames --only-used
passenger scan user@example.com --usernames --username-categories development,social

# Username-only scan (without an e-mail)
passenger username johndoe --categories development,social
passenger modules --kind username      # list the 5,789 username platforms
passenger modules --kind email|username|all

# Intrusive checks (may send a password-reset e-mail to existing accounts)
passenger scan user@example.com --sites flickr --include-intrusive

# Module catalogue and preflight intel
passenger modules
passenger modules --category social --json
passenger intel user@example.com --breaches
passenger cache path
passenger cache clear
```

> `passenger user@example.com` is equivalent to `passenger scan user@example.com`.

### Sample output

A responsive startup banner is shown on launch and on `passenger` / `passenger --help`:

```text
╭──────────────────────────────────────────────────────────────╮
│              ____   _    ____ ____  _____ _   _  ____ ...   │
│             |  _ \ / \  / ___/ ___|| ____| \ | |/ ___| ...  │
│             ... ASCII Passenger logo ...                     │
│                                                              │
│         precision-first e-mail footprint scanner             │
│          Passenger v1.8.3  ·  by @kadirkayacan               │
│            github.com/KadirKayacan/Passenger                 │
╰──────────────────────────────────────────────────────────────╯

Target  example@example.com
        420 sites checked in 31.7s · verification on · control probes on
╭────────────────────────── Preflight intel ──────────────────────────╮
│ mail routing: Google Workspace (gmail-smtp-in.l.google.com, …)      │
│ domain: registered 1995-08-13 (31.3y ago) · DNSSEC ✓                │
│ DNS: SPF ✓ · DMARC ✓ none · NS ns1.google.com (+3)                  │
╰─────────────────────────────────────────────────────────────────────╯

▸ Registered (29)
  Site          Category      Confidence   Details
  instagram ✓   social               99%   e-mail already attached to an Instagram account
  pinterest ✓   social               97%   e-mail already registered with Pinterest
  github ✓      development          96%   e-mail is published on GitHub profile @…
  envato ✓      shopping             97%   e-mail already in use on Envato
  canva         creator              85%   community module canva reports the account exists  · userscanner
  …

╭──────────────────────── Discovered details ─────────────────────────╮
│ Usernames      jdoe (github, duolingo) · johndoe (gravatar)         │
│ Display names  John Doe (gravatar, duolingo)                        │
│ Phone hints    +90***123 (userscanner site)                         │
│ Profile URLs   7 profile URLs                                       │
│ Account details entity_type: teacher · account_status: active …     │
╰─────────────────────────────────────────────────────────────────────╯

╭───────────────────────────── Assessment ────────────────────────────╮
│ Exposure heuristic  ELEVATED  48/100  ·  23 confirmed · identity    │
│                     link: partial · confidence: high                │
│ Correlations        • username jdoe on 4 sites (github, duolingo…)  │
│ Score factors       • Account spread +25  (23 confirmed accounts)   │
│                     • Sensitive categories +25  (finance, social…)  │
│                     • Recovery / linked identifiers +8              │
│                     • Domain hygiene +1                             │
│ Recommendations     1) Change passwords for breached services …     │
│                     2) Manually review unverified positive(s) …    │
╰─────────────────────────────────────────────────────────────────────╯

▸ Unknown / not verifiable (114)
  Reasons  blocked / bot wall 55  ·  rate limited 29  ·  ambiguous response 27
  Site / Reason / Details table for every unknown probe
  (use --no-show-unknown to hide, --proxy for blocked hosts)

▸ Not registered (166)
  Category         Not registered sites
  social           discord, facebook, pinterest, reddit, tumblr, …
  development      bitbucket, gitlab, …
  (use --no-all to hide)

───────────────────────────────────────────────────────────────────────
Summary  ✓ registered 29  ·  ✗ not registered 166  ·  ? unknown 114
Passenger v1.8.3  ·  by @kadirkayacan
```

---

## Standard scan output is now complete

A standard `passenger scan` run shows every result group:

- **Registered:** confirmed accounts (site with ✓ verified mark, category, confidence, details; non-native sources tagged dimly),
- **Discovered details:** all findings (no truncation, aligned label/value rows),
- **Username-derived profiles:** username pivot results if present,
- **Assessment:** exposure heuristic, correlations, score factors and recommendations,
- **Unknown / not verifiable:** reason breakdown + compact table of unknown/error probes,
- **Not registered:** compact category-grouped list of negative sites.

The terminal header and footer credit the developer, **@kadirkayacan**.

The terminal layout is responsive: narrow terminals switch tables to compact two-line blocks, long metadata/summary lines wrap with hanging indentation, wide terminals are capped at a readable 112-column content width, and all content stays within the terminal width. The startup banner adapts from the ASCII logo to a compact panel on narrow terminals; running `passenger` with no arguments or `passenger --help` also shows it.

Use `--only-used` for a short summary, and `--no-show-unknown` / `--no-all` to hide sections. JSON, CSV, Markdown and HTML reports always contain all results.

---

## Accuracy model and error controls

1. **No authoritative signal → no negative.** Modules only decide when they see an unambiguous "taken" / "available" response. 429, bot walls, captchas, unexpected HTML/JSON, flow changes → `unknown` (with a reason code: `rate_limited`, `blocked`, `ambiguous`, `unsupported`, `timeout`, `network_error`, `module_error`…).
2. **Independent verification of positives.** `--verify` (on by default) re-queries every `registered` result. Gravatar uses MD5 as primary and SHA-256 on another host as secondary. If the second probe disagrees, the result becomes `unknown / verification_conflict`.
3. **Wildcard control probe (on by default).** For every **positive** finding, a random address `psgrctl<random>@<same-domain>` is sent to the same site. If the endpoint reports that address as registered too, the result becomes `unknown / control_failed`. A passed control adds +0.02 confidence. `--control` also probes negatives; `--no-control-positives` disables positive controls for speed.
4. **Community and legacy modules carry lower confidence.**
   - `userscanner` positives have a 0.80 base, negatives 0.66 (`source: userscanner`).
   - `holehe` positives have a 0.78 base, negatives 0.64 (`source: holehe`).
   - Unreliable modules are blocklisted: `office365` (wildcard Autodiscover false positives) in both bridges; `flickr` in user-scanner/MailAccess (broken Cognito SignUp check); `samsung`, `evernote`, `rocketreach` in the holehe bridge. The built-in Flickr module is gated behind `--include-intrusive`.
   - Community modules with the same name as a native module are used as fallbacks only.
5. **Specialised precision checks.**
   - **GitHub:** the search API is fuzzy, so every candidate profile is re-fetched and only an exact e-mail match is positive. The current `/email_validity_checks` flow is tried next.
   - **Discord / DevRant:** deliberately invalid credentials or blank fields make account creation impossible.
   - **Amazon / Notion / Snapchat:** blocked or changed flows become `unknown`, never negative.
   - **Envato:** uses a dedicated HTTP/1.1 client because its Imperva WAF rejects HTTP/2 with 403 (proxy/TLS options preserved).
   - **Instagram / Pinterest / CodePen / GitHub:** current 2026 endpoints; CodePen bypasses Cloudflare TLS checks with `curl_cffi` (otherwise gracefully `unknown`).
   - **SoundCloud:** extracts `client_id` from the page; DataDome captchas become `unknown / blocked`.
6. **Error classification.** Network errors, timeouts, 429s, WAF/Cloudflare blocks and unexpected responses are reported separately; none is ever counted as "not registered". Transient results are not cached.
7. **MX preflight.** If the domain has no MX/A record, scanning stops unless `--force` is passed.
8. **Platform alias merging.** Modules covering the same platform under different names (`chess`/`chess_com`, `twitter`/`x`) are merged; conflicting outcomes are kept transparently in `extra.merged_from`.
9. **Cross-pack fallback chain.** Same-name modules (`native → user-scanner → MailAccess → holehe`) become one composite check. If the primary is `unknown`/errors, the next pack is tried; `source` shows which pack actually answered and `extra.fallback` records why the primary failed. Positives are always accepted; however, a low-trust `holehe` negative does not overwrite a blocked primary (to avoid false negatives).
10. **Live validation.** A full scan of a non-existent test address across 420 platforms produced **0 false positives**; a real test address returned 100+ confirmed records; the MailAccess forum pack produced 0 hits on the non-existent address and 17+ verified hits on the test address. Username catalogue scans with a random non-existent handle produced no false matches; every bundled Maigret username entry was accepted only after hitting its claimed handle and missing its unclaimed control handle. **76 automated tests** verify the engine, bridges, parsers, assessment and outputs without network access.

### Confidence labels

| Confidence | Range | Meaning |
|---|---|---|
| `high` | ≥ 0.80 | Strong, usually JSON-based, authoritative signal |
| `medium` | 0.55–0.79 | Unverified positive or community-module verdict |
| `low` | < 0.55 | Weak/conflicting signal (rarely shown) |

---

## Native modules — 41

Each live-tested, with precise parsing:

| Category | Sites |
|---|---|
| Identity / e-mail | `gravatar`, `microsoft`, `firefox` (Mozilla Account, HTTP/2), `protonmail`, `adobe`, `behance` (Adobe ID) |
| Social | `twitter` (X), `instagram`, `discord`, `pinterest`, `snapchat`, `plurk` |
| Developer | `github`, `replit`, `codepen`, `codecademy`, `hackerrank`, `huggingface`, `devrant` |
| Business / CRM / freelance | `atlassian`, `hubspot`, `insightly`, `freelancer`, `coursera`, `anydo` |
| Entertainment / media / creator | `disney`, `stremio`, `spotify`, `soundcloud`, `bandlab`, `flickr` (gated) |
| Gaming / fitness / community | `chess`, `myfitnesspal`, `nextdoor` |
| Shopping / events / hosting | `envato`, `amazon`, `eventbrite`, `neocities` |
| CMS / productivity / learning | `wordpress`, `notion`, `duolingo` |

**Note:** Some sites show bot walls to data-centre IPs (e.g. GitHub, Replit, Amazon, Notion, Snapchat are blocked in this environment; Chess/Instagram occasionally return 429). Passenger never reports those as "not registered"; it shows `unknown / blocked` or `unknown / rate_limited`. They may work on your home/office network.

---

## Optional community packs

### `user-scanner` bridge (167 active e-mail modules by default, MIT)

If `user-scanner` is installed, its 213 active e-mail modules are loaded; after removing overlaps with native modules and the blocklisted `office365`/`flickr`, **167 default platforms (183 with adult)** are added: `canva`, `figma`, `quora`, `stackoverflow`, `dropbox`, `facebook`, `medium`, `tumblr`, `deezer`, `quizlet`, `gumroad`, `kick`, `vimeo`, `hackerone`, `hackthebox`, `rubygems`, `xda`, `etsy`, `flipkart`, `walmart`, `naturabuy`, `vivino`, `komoot`, `skyscanner`, `emirates`, `bbc`, `cnn`, `nytimes`, dozens of language-learning apps and more. The adult category (`--include-adult`) adds 16 modules.

- Source label: `source: userscanner`, method: `community`.
- Extra fields (phone, username, verification state, URL, media) are reported in `extra` and summarised in the details column.
- Module errors, rate limits and WAF responses become `unknown`, never negative.
- `--proxy` applies to both `curl_cffi` and the modules' own `httpx` clients.
- Disable with `--no-userscanner` or `--source native`.

### Bundled username catalogues (5,789 platforms without extra installs)

The username catalogue ships inside the package and always loads, even when the optional `user-scanner` package is not installed:

- **`user-scanner` username pack** (2,274 non-adult / 2,297 with adult): optional runtime pack, MIT.
- **MailAccess validated username catalogue** (`passenger/data/mailaccess_username_sites.json`): 2,265 entries, 1,316 new platforms after domain deduplication, MIT.
- **Maigret validated username catalogue** (`passenger/data/maigret_username_sites.json`): 2,216 non-engine entries from [Maigret](https://github.com/soxoj/maigret) (MIT), each validated live against its claimed handle and unclaimed control handle; 2,201 new platforms after deduplication.

Entries from all packs are deduplicated by domain. Username probes use `status_code`, `message`, `json` and `response_url` detectors with WAF/challenge guards, non-discriminating URL rejection and conservative confidence (0.68). HTTP 401/403/406/429/451 and 5xx responses are always inconclusive, never negatives.

### `holehe` bridge (77 modules: 18 primary + 59 fallbacks)

If `holehe` is installed, legacy community modules are loaded; overlaps with native/user-scanner/MailAccess modules and broken modules on the blocklist are excluded. Results carry `source: holehe` and lower confidence. Disable with `--no-holehe`.

### `MailAccess` declarative e-mail specs (229 checks, MIT)

E-mail existence specs from [MailAccess](https://github.com/KatrielMoses/MailAccess) (MIT) are bundled (`passenger/data/mailaccess_email_specs.json`): **229 enabled, non-intrusive checks** (131 XenForo forums, Steam, edX, Evernote, RocketReach, Femometer, My Period Tracker and others). 137 are new platforms and 92 are updated/fallback specs for names already covered by other packs.

The spec engine supports:
- Prefetch + token extraction (regex, before/after, cookie; empty `_xfToken` accepted), form/json/raw bodies, `exists` / `absent` / `rate_limited` / `inconclusive` verdicts.
- **Multilingual XenForo login oracle:** JSON-wrapped HTML (`html.content`, `templateHtml`, `errors`) is decoded; "user not found" / "incorrect password" messages in English, Russian, Ukrainian, Finnish, Vietnamese, Spanish, French, Italian, Portuguese, Polish, Dutch, Czech/Slovak, German, Arabic, Turkish, Indonesian, Chinese and Japanese are recognised.
- **Redirect preservation:** 301/302/307/308 responses are retried at the target URL with the same method and POST body.
- **Hardening:** bot/captcha pages returned with HTTP 200 are treated as challenges; rules that only check HTTP status are not applied to empty or non-JSON bodies (prevents false positives/negatives).
- Standard requests blocked by a 403/challenge are retried once with `curl_cffi` browser impersonation.
- Source label `source: mailaccess`; disable with `--no-mailaccess` or `--source native`.

---

## Commonly "missing" platforms and their status

If a major platform appears missing or `unknown`, it is usually due to the platform's own protection rather than a missing module:

| Platform | Status | Explanation |
|---|---|---|
| **GitHub** | Module exists (`native`) | Returns registered when the public profile e-mail matches exactly. If the e-mail is private, the `/signup` e-mail validity endpoint is required; it returns DataDome 403 to data-centre IPs. It works on home networks/proxies; here `unknown / blocked` is the honest result. |
| **Flickr** | Module exists (`native`, gated) | The old `user-scanner` Flickr module checked Cognito SignUp and now reports **every address as available** (false negative); it was removed. A real oracle based on Cognito `ForgotPassword` was added: existing accounts receive a code, unknown ones return `UserNotFoundException`. Because it sends e-mail it is behind `--include-intrusive`. |
| **LinkedIn** | Not supported | Automated password-reset requests return anti-bot 999; the current reset flow may hide account existence behind a generic message. There is no reliable non-intrusive public existence API; it is not included to avoid false results. |
| **TryHackMe** | Not supported | The signup endpoint (`/api/v2/auth/signup`) enforces reCAPTCHA and there is no separate public e-mail existence API. If the username is known, `passenger username <handle>` can scan the public profile. |
| **Amazon / Notion / Snapchat** | Modules exist | Bot walls/flow changes cause `unknown` from data-centre IPs. The fallback chain no longer lets a low-trust legacy negative overwrite a blocked primary, so Amazon honestly stays `unknown` here. |
| **Reddit, Twitch, TikTok, Apple, PayPal** | Not supported | These platforms have no public, captcha-free, side-effect-free e-mail existence query; unreliable endpoints were not added. |

`--include-intrusive` only enables checks that may explicitly send a password-reset e-mail (currently Flickr). In a default scan such modules are disabled and appear as `unknown` with the reason displayed.

---

## Why are there "unknown" results?

Passenger is precision-first: if a site does not give a **decisive** "registered" or "not registered" signal, the result is `unknown`; it is never converted into a negative by guesswork. A scan of a non-existent test address across 420 platforms produced:

| Status | Before (v1.4) | Latest full scan (v1.5+) |
|---|---:|---:|
| `not_registered` | 206 | **256** |
| `unknown` | 208 | **161** |
| `error` | 5 | **2** |
| False positives on test address | 0 | **0** |

Distribution of `unknown` reasons (also shown by `--show-unknown`, in Markdown and in the JSON `unknown_reasons` field):

- **`blocked` (55):** Cloudflare/DataDome/Imperva WAFs reject the data-centre IP with 403.
- **`rate_limited` (29):** Site or module returns 429/rate-limit (e.g. Pinterest, Chess, HubSpot, some forums).
- **`ambiguous` (27):** The site responded but the response matched no decisive marker (new captcha type, different HTML, empty body).
- **`module_error` (25):** Community module could not find expected field/CSRF (Turnstile, GraphQL error, changed HTML).
- **`unsupported` (15):** Prefetch token could not be extracted or the flow changed completely (dead vBulletin forums, Snapchat).
- **`network_error` (11):** DNS failure, SSL interception or timeout on this network.

**Unknown-reduction work in v1.5+:** decoding XenForo JSON-wrapped error messages + login oracle in 18 languages, empty `_xfToken` support, POST-preserving redirect handling, HTTP 200 challenge detection, requiring a JSON body for status-only rules, and the cross-pack fallback chain (14 results resolved by fallbacks). MailAccess unknown dropped from 94 to ~82–90 and not_registered rose from 43 to ~98; MailAccess hits on the test address rose from 17 to 45 (all passed verification/control).

**Why do remaining unknowns not drop?** Because (1) the scan originates from a data-centre IP that many sites block as bots, (2) some old community modules/forums are dead or bot-protected, and (3) some sites genuinely return ambiguous/empty responses. A home network/residential proxy (`--proxy`), `--insecure` for local SSL interception, and lower `--concurrency` significantly reduce `blocked`/`network_error` counts.

---

## Domain intelligence (RDAP + DNS)

Every scan collects public domain registration data in addition to MX records (`--no-mx-check` skips this step too):

- **RDAP:** creation date, age (days/years), last change, expiry, registrar, domain statuses, nameservers, DNSSEC. Queried via `rdap.org`; absent TLD services are left empty gracefully.
- **DNS:** SPF record (`v=spf1`), DMARC record and policy (`p=none/quarantine/reject`), NS records.
- Displayed in the preflight panel, JSON `intel.dns` / `intel.rdap`, HTML and Markdown reports, and used by the assessment (young domain, missing/weak DMARC).

Example:

```text
domain: registered 1995-08-13 (31.3y ago) · registrar MarkMonitor Inc. · expires 2027-08-12
DNS: SPF ✓ · DMARC ✓ none · DNSSEC ✗ · NS ns1.google.com (+3)
```

---

## Assessment — correlations, score and recommendations

`analysis.py` builds an explainable assessment from confirmed accounts; it appears as `assessment` in JSON and as an **Assessment** section in terminal/HTML/Markdown:

- **Correlations:** values (username, display name, phone, avatar, linked account) repeated across 2+ platforms, with counts and site lists. `identity_link` (`strong` / `partial` / `weak` / `none`) is derived from that overlap.
- **Exposure score (0–100):** a fully transparent heuristic; every point appears with its reason in `factors`:
  - *Account spread* (0–25): confirmed account count,
  - *Sensitive categories* (0–25): finance, identity, business, social, shopping, adult, development… weights,
  - *Recovery / linked identifiers* (0–16): phone hint, alternate e-mail, linked account,
  - *Breach exposure (HIBP)* (0–20): breach count when `--breaches` is queried,
  - *Domain hygiene* (0–15): disposable/role account, domain younger than a year, missing SPF/DMARC.
  - Levels: `low` (<15), `moderate` (<35), `elevated` (<60), `high` (≥60). If the unverified-positive ratio exceeds 20%, assessment confidence becomes `medium`.
- **Timeline:** discovered account creation dates listed chronologically.
- **Recommendations:** concrete actions such as passwords/MFA for breached services, manual review of unverified positives, hardening recovery details, young-domain/DMARC warnings, alias use for high account spread.

This score is not a factual risk verdict; it is a prioritisation aid based only on the listed factors.

---

## Discovered details

Metadata extracted from confirmed accounts is collected under `findings`. Values are deduplicated case-insensitively with their source sites:

| Group | Example sources |
|---|---|
| `usernames` | Gravatar `preferredUsername`, GitHub `login`, Duolingo `username`, username-pack handles |
| `display_names` | Gravatar `formatted`, Pinterest/TikTok/YouTube names, holehe `FullName` |
| `emails` | holehe `emailrecovery`, module `other_emails` / `recovery_email` |
| `phones` | holehe `phoneNumber`, Allen/Vedantu phone hints, username-profile phones |
| `profile_urls` | GitHub, Duolingo, TikTok, Steam, Pinterest profiles, Gravatar `urls` |
| `avatars` | Gravatar, GitHub, Steam, TikTok, Pinterest, YouTube avatars |
| `locations`, `bios` | Gravatar `currentLocation`/`aboutMe`, GitHub `bio`/`location`, TikTok bio |
| `created_dates` | GitHub `created_at`, Proton PGP key date, holehe creation date |
| `linked_accounts` | Verified accounts linked to Gravatar (domain + username + URL) |
| `details` | `entity_type: teacher`, `account_status: locked`, `followers: 111900`, `login_method: password`, `subscription_status: unsubscribed`… |

This information appears:
- in the terminal `Discovered details` panel (all groups, with sources),
- in JSON reports as the `findings` object (complete list, with sources),
- in HTML reports as badges,
- in Markdown reports under `## Discovered details`,
- in CSV in each row's `extra_json` column.

When Gravatar is found, linked accounts, phones, URLs and photos from the profile JSON are also fetched.

---

## Username pivot — 5,789 additional platforms

The e-mail local part (`first.last+tag@…` → `first.last`, `firstlast`), its canonical form and **usernames discovered during the e-mail scan** (e.g. Gravatar/Duolingo/GitHub usernames) are scanned across a **5,789-platform** catalogue combining `user-scanner` (2,274), the MailAccess validated username catalogue (1,314 new platforms; 2,265 validated entries), and the validated Maigret catalogue (2,201 new platforms; 2,216 entries verified live and deduplicated by domain). Username entries support `status_code`, `message`, `json` and `response_url` detectors with WAF/challenge guards and non-discriminating URL rejection.

This is an **indirect** signal — a handle may belong to someone else — so:
- it is shown in a separate section (`Username-derived profiles`),
- confidence is 0.68 (`source: username`),
- `--verify` / control probes apply to e-mail results; username hits are not treated as confirmed e-mail registrations,
- hits enrich the `findings` panel with profile URL, display name, avatar, bio, follower count, account date, etc.

Usage:

```bash
# Automatic pivot after the e-mail scan (local part + discovered handles, max 3)
passenger scan user@example.com --usernames --only-used

# Fast pivot limited by category
passenger scan user@example.com --usernames --username-categories development,social

# Direct username scan (5,789 sites, several minutes, concurrency 40)
passenger username johndoe
passenger username johndoe --sites github,instagram,reddit,steam,telegram
passenger username johndoe --include-adult --categories social,community
```

The adult category (40 modules) is excluded by default. A full username scan covers 5,789 sites and typically takes several minutes depending on network speed; use `--sites`, `--skip` and `--categories` to shorten it. `passenger modules --kind username` lists all username platforms.

---

## Adding sites

### 1. Without code — declarative JSON

`*.json` files under `./sites.d/`, `~/.config/passenger/sites.d/`, or `--sites-dir DIR` are auto-loaded. Example (`examples/chess_declarative.json`):

```json
{
  "name": "chess_example",
  "domain": "chess.com",
  "category": "gaming",
  "method": "availability_api",
  "description": "Chess.com e-mail availability endpoint",
  "base_confidence": 0.95,
  "request": {
    "method": "GET",
    "url": "https://www.chess.com/callback/email/available",
    "params": {"email": "{email}"},
    "headers": {"Accept": "application/json"}
  },
  "rules": {
    "registered":     [{"status": [200, 226], "json_path": "isEmailAvailable", "equals": false}],
    "not_registered": [{"status": 200,      "json_path": "isEmailAvailable", "equals": true}]
  }
}
```

- Template variables: `{email}`, `{email_lower}`, `{email_url}`, `{local}`, `{domain}`, `{md5}`, `{sha256}` (work in URL, params, headers, json and data).
- Condition keys: `status`, `json_path` + (`equals`, `not_equals`, `in`, `contains`, `regex`, `exists`, `truthy`), `body_contains`, `body_not_contains`, `body_regex`.
- A rule set can be a list of condition dicts (all AND) or a list of lists (any OR).
- Unmatched responses automatically return `unknown`; 429 / bot walls / 5xx responses are converted to `unknown` by the engine.

Try it:

```bash
passenger scan test@gmail.com --sites-dir examples --sites chess_example --only-used
```

### 2. Python plugin

Load a file or directory with `--plugins PATH` (`examples/plugin_example.py`):

```python
from passenger.registry import site

@site("site_name", "site.com", "social", "availability_api", "Description", base_confidence=0.92)
async def site_name(ctx):
    r = await ctx.client.get("https://site.com/api/email-available", params={"email": ctx.email})
    if (blocked := ctx.guard(r, what="Site")):
        return blocked
    data = ctx.json(r) or {}
    if data.get("taken") is True:
        return ctx.registered("account exists", confidence=0.92, evidence="site:taken=true")
    if data.get("taken") is False:
        return ctx.not_registered("no account", confidence=0.9, evidence="site:taken=false")
    return ctx.unknown("unexpected response", reason="ambiguous")
```

---

## CLI reference

| Option | Description |
|---|---|
| `--only-used` | Show only registered results (default report already shows all sections) |
| `--show-unknown` / `--no-show-unknown` | Show/hide unknown/error probes with reasons (default: on) |
| `--all` / `--no-all` | Show/hide negative results (default: on) |
| `--min-confidence N` | Hide registered results below this confidence |
| `--verify` / `--no-verify` | Positive verification (default: on) |
| `--verify-negatives` | Also verify negatives |
| `--control` | Apply wildcard control probes to negatives too |
| `--control-positives` / `--no-control-positives` | Automatic wildcard control for positives (default: on) |
| `--paranoid`, `--deep` | Verification + negative verification + all control probes + 2 retries |
| `--aliases` | Also scan canonical Gmail dot/+tag and plus-alias variants |
| `--include-intrusive` | Enable intrusive checks (e.g. Flickr password reset) |
| `--source all\|native\|declarative\|mailaccess\|plugin\|userscanner\|holehe` | Module sources |
| `--no-mailaccess`, `--no-userscanner`, `--no-holehe` | Disable the corresponding pack |
| `--sites`, `--skip`, `--categories`, `--exclude-categories` | Site/category filters |
| `--include-adult` | Include adult sites (excluded by default) |
| `--sites-dir DIR`, `--plugins PATH` | Declarative/plugin directories (repeatable) |
| `--concurrency`, `--per-host`, `--host-delay`, `--timeout`, `--retries` | Network policy |
| `--proxy`, `--user-agent`, `--no-http2`, `--insecure` | Network/proxy settings |
| `--cache` / `--no-cache`, `--cache-ttl`, `--refresh`, `--clear-cache` | Cache |
| `--no-mx-check`, `--force` | Skip MX preflight / continue despite warnings |
| `--breaches`, `--hibp-key` | HIBP breach query (`HIBP_API_KEY` env var) |
| `-o FILE`, `--format json\|csv\|md\|html`, `--json`, `--html FILE`, `--csv FILE`, `--md FILE` | Report outputs |
| `--fail-on-registered` | Exit code 2 if any account is confirmed |
| `--no-color`, `--quiet`, `--no-progress` | Display |
| `passenger username HANDLE ...` | 5,789-site username scan (`--sites`, `--skip`, `--categories`, `--include-adult`, `-o`, `--json`) |
| `passenger modules --kind email\|username\|all` | List e-mail or username platform catalogues |
| `passenger modules --no-progress` etc. | Module listing options |

**Exit codes:** `0` success · `1` error/invalid target · `2` `--fail-on-registered` matched · `130` interrupted.
**Multiple e-mails:** `passenger scan a@x.com b@y.com -o report.json` → `report_a.json`, `report_b.json`. With `--json`, multiple reports are printed as a JSON array.

---

## Architecture

```text
passenger/
├── cli.py                 # argparse CLI, progress bar, filters
├── engine.py              # asyncio scan engine: semaphore, retry, verification, control probe
├── http.py                # polite transport: per-host semaphore + delay/jitter, HTTP/2, proxy
├── impersonate.py         # optional curl_cffi browser impersonation (session + proxy)
├── registry.py            # @site / @verifier registry, module discovery, fallback chain
├── context.py             # CheckContext: registered/not_registered/unknown, guard(), json()
├── models.py              # Status, Outcome, SiteSpec, CheckResult, ScanReport
├── preflight.py           # e-mail validation, MX, DNS/RDAP, provider, disposable, role, alias
├── intel.py               # Gravatar profile + HIBP breach query
├── cache.py               # SQLite cache (hashed keys; transient results not cached)
├── declarative.py         # JSON site definitions and rule engine
├── bridge_userscanner.py  # user-scanner e-mail bridge + blocklist
├── bridge_mailaccess.py   # MailAccess declarative e-mail spec engine (229 checks, multilingual login oracle)
├── bridge_usernames.py    # username catalogue (user-scanner + MailAccess + Maigret) + pivot engine
├── bridge_mailaccess_usernames.py  # MailAccess validated username probes
├── bridge_maigret_usernames.py     # Maigret validated username probes
├── bridge_holehe.py       # holehe legacy bridge + blocklist
├── findings.py            # structured identity extraction from confirmed accounts
├── analysis.py            # correlations, explainable exposure score, recommendations
├── output.py              # Rich terminal output, JSON/CSV/MD/HTML exports
├── modules/               # 41 native site modules (15 category files)
└── data/                  # disposable domains + MailAccess e-mail/username specs + Maigret username catalogue
```

### Tests

```bash
.venv/bin/python -m pytest -q     # 76 tests
```

Tests run without network access; `httpx.MockTransport` and fake modules verify the accuracy logic, verification/control probes, bridges, parsers, assessment and outputs. GitHub Actions runs the same test suite on Python 3.11, 3.12 and 3.13.

---

## Limitations and transparency

- **Bot walls and rate limits:** Some sites block data-centre IPs. The result becomes `unknown`; this is accuracy protection, not a failure. Home network, lower `--concurrency` or `--proxy` improves success.
- **Endpoint changes:** Sites can change flows. Passenger never counts an unrecognised response as negative; it returns `unsupported` / `ambiguous` / `module_error`. Modules need periodic maintenance.
- **Community packs:** `user-scanner`, `holehe`, MailAccess and Maigret data remain under their own licences; Passenger presents them with conservative confidence and verification/control probes. For highest assurance use `--source native --paranoid`.
- **Account creation is never intended:** Modules never try to create real accounts; registration-endpoint modules send deliberately invalid/blank credentials.
- **Assessment score:** An explainable heuristic for prioritisation, not a definitive legal/security risk verdict. Factors and points are listed explicitly in reports.
- **RDAP/DNS:** Some TLDs have no RDAP service or incomplete DNS records; corresponding fields remain empty and the score is unaffected.
- **Username pivots:** Username matches do not prove e-mail registration; they are reported separately with lower confidence. A full username scan covers 5,789 sites and may take several minutes; use category/site filters to speed it up.
- **Cache behaviour:** Rate limits, bot walls, timeouts, network errors and control failures are not cached; they are retried on the next scan. Definitive results (`registered` / `not_registered` / verified `unknown`) are served from cache for the TTL.
- **Legal/ethical use:** Scan only addresses you are authorised to investigate. While usage is legally permitted, please respect privacy and terms of service.

## Credits

- [user-scanner](https://github.com/kaifcodec/user-scanner) — MIT-licensed, 210+ active e-mail and 2,200+ username modules and browser-impersonation approach.
- [holehe](https://github.com/megadose/holehe) — optional legacy module pack.
- [MailAccess](https://github.com/KatrielMoses/MailAccess) (MIT) — 229 declarative e-mail existence checks (forums, Steam, edX, Femometer, My Period Tracker, etc.), validated username catalogue and multilingual login-oracle approach.
- [Maigret](https://github.com/soxoj/maigret) (MIT) — public username-site catalogue; 2,216 non-engine entries were adapted and live-validated for the bundled username pack. BandLab's public availability endpoint was validated against independent open-source implementations (MailHawk, MIT).
- [curl_cffi](https://github.com/lexiforest/curl_cffi) — browser TLS fingerprint impersonation.
- [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) — CC0 disposable domain list.
- Open-source OSINT community (blackbird, OSINTsweep and others) — inspiration for some public endpoint techniques; Passenger code and accuracy engine belong to this project.

See `THIRD_PARTY_NOTICES.md` for licence texts and bundled data attribution.
