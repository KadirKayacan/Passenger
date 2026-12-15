# Security & responsible use

- **No secrets in the repository:** Passenger ships without API keys, cookies,
  credentials or personal data. Optional HIBP access uses the `HIBP_API_KEY`
  environment variable at runtime only.
- **Authorised use:** Use Passenger only on e-mail addresses you own or are
  explicitly authorised to investigate. The tool performs public, non-intrusive
  existence probes by default. Intrusive checks that may send a password-reset
  e-mail (for example the Flickr check) are disabled unless `--include-intrusive`
  is explicitly passed.
- **Reporting a vulnerability:** Open a private security advisory at
  <https://github.com/KadirKayacan/Passenger/security/advisories/new> or open an
  issue without sensitive details.
