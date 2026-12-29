# Changelog

## 1.8.3

- Added a responsive startup banner (ASCII logo on standard/wide terminals,
  compact panel on narrow terminals) with version, tagline and developer credit.
- `passenger` with no arguments and `passenger --help` now display the banner
  before help; scan/modules/intel/username headers show the same banner.
- Banner fits terminal widths from 20 to 200 columns (content capped at 112);
  84 automated tests.

## 1.8.2

- Responsive terminal output across narrow, standard and ultra-wide terminals:
  tables switch to compact blocks on narrow widths, metadata/summary/section
  notes wrap with hanging indentation, long values fold instead of overflowing,
  and report/panel/table content width is capped at 112 columns on wide screens.
- Added responsive layout tests for widths 40–200 columns (82 tests total).

## 1.8.1

- Redesigned the terminal scan report: simpler tables, compact category-grouped
  not-registered list, aligned findings/assessment panels, one-line summary,
  and a cleaner header.
- Added developer credit **@kadirkayacan** to the terminal header/footer, the
  `version` command, Markdown reports and HTML report footer.
- 77 automated tests.

## 1.8.0

- Added a live-validated Maigret username catalogue (`passenger/data/maigret_username_sites.json`):
  +2,201 new non-adult username platforms (2,216 entries, each accepted only after
  hitting its claimed handle and missing its unclaimed control handle). Username
  catalogue is now 5,789 platforms non-adult / 5,829 including adult; supported
  checks overall are 6,200+.
- Bundled username catalogues (MailAccess + Maigret) now load even without the
  optional `user-scanner` package; `passenger username` and `--usernames` work
  out of the box, and `passenger modules --kind username` lists all platforms.
- Hardened username classification: HTTP 401/403/406/429/451 and 5xx responses
  are always inconclusive, never converted into false negatives.
- Added native BandLab e-mail availability module (422 default e-mail modules /
  438 including adult; 436 / 420 unique platforms after alias merging).
- Updated documentation, third-party notices and attribution; 76 automated tests.

## 1.7.0

- Added MailAccess validated username catalogue (+1,314 new username platforms in
  addition to user-scanner, 3,588 total non-adult username platforms; 4,000+
  supported checks overall). `passenger modules --kind username` lists them.
- Standard `passenger scan` now shows all result sections by default:
  registered, discovered details, username hits, assessment, unknown probes with
  reasons/details, and not-registered results. Use `--only-used`,
  `--no-show-unknown` or `--no-all` for a shorter view.
- Added gated Flickr password-reset oracle (`--include-intrusive`); removed the
  broken legacy Flickr e-mail check that reported every address as available.
- Hardened fallback chain: low-trust legacy negatives no longer overwrite a
  blocked primary module's `unknown`.
- Repository hygiene: third-party notices, CI workflow, security policy,
  changelog and clean `.gitignore`.

## 1.6.0

- Fixed Flickr false-negative module; added gated Cognito password-reset oracle.
- Removed a state-mutating candidate probe before release.
- Documented platform limitations and fallback hardening.

## 1.5.0

- Multi-language XenForo login oracle (18 languages), JSON-wrapped HTML decoding,
  empty `_xfToken` support, POST-preserving redirect handling, HTTP 200 challenge
  detection, status-only rule hardening and cross-pack fallback chain.
- MailAccess e-mail catalogue expanded to 230 specs (137 new platforms).

## 1.4.0

- Added MailAccess declarative specs (XenForo forums, Steam, edX, Evernote,
  RocketReach, Femometer, My Period Tracker) and curl_cffi fallback.
- Unknown-reason breakdown in terminal / Markdown / JSON.

## 1.3.0

- RDAP + DNS domain intelligence (SPF, DMARC, DNSSEC, registrar, domain age).
- Correlation and explainable exposure assessment with recommendations.
- Gravatar enrichment and structured `findings`.

## 1.2.0

- Username pivot scanning across 2,274 sites; `passenger username` command.
- Control probes enabled by default for positives; alias merging.
- Rich findings panel and JSON/CSV/Markdown/HTML exports.

## 1.1.0

- Added user-scanner bridge, new native modules (Atlassian, HubSpot,
  HackerRank, Hugging Face, DevRant, MyFitnessPal, Neocities, Disney, Stremio,
  Nextdoor, Coursera, Any.do, Plurk, etc.), browser impersonation and updates
  to Instagram/Pinterest/Envato/CodePen/GitHub checks.

## 1.0.0

- Initial release: async engine, verification, control probes, MX preflight,
  native modules, cache, terminal/HTML/JSON/CSV/Markdown output.
