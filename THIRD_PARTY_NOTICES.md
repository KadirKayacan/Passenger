# Third-party notices

Passenger is licensed under the MIT License (see `LICENSE`). It bundles or
optionally depends on the following third-party works:

## Bundled data

### MailAccess — MIT License

- Source: https://github.com/KatrielMoses/MailAccess
- Copyright (c) 2026 Katriel Moses
- Bundled files (adapted, filtered and re-formatted as JSON):
  - `passenger/data/mailaccess_email_specs.json`
  - `passenger/data/mailaccess_username_sites.json`

```
MIT License

Copyright (c) 2026 Katriel Moses

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Maigret — MIT License

- Source: https://github.com/soxoj/maigret
- Copyright (c) 2020-2026 Soxoj
- Bundled file (adapted, filtered to validation-verified non-engine entries and
  re-formatted as JSON):
  - `passenger/data/maigret_username_sites.json`

```
MIT License

Copyright (c) 2020-2026 Soxoj

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### disposable-email-domains — CC0 1.0 Universal

- Source: https://github.com/disposable-email-domains/disposable-email-domains
- Bundled file: `passenger/data/disposable_domains.txt`
- License: CC0 1.0 Universal (public domain dedication).

## Optional runtime dependencies (not vendored)

| Package | License | Usage |
|---|---|---|
| `httpx` | BSD-3-Clause | HTTP client |
| `dnspython` | ISC | MX / TXT / NS lookups |
| `rich` | MIT | Terminal UI |
| `curl_cffi` | MIT | Optional browser TLS impersonation |
| `user-scanner` | MIT (Copyright (c) 2025 Kaif) | Optional 2,274 username / 213 e-mail modules loaded at runtime (bundled MailAccess/Maigret username catalogues work without it) |
| `holehe` | GPL-3.0 | Optional legacy e-mail modules loaded at runtime; not vendored. Passenger does not link against holehe when the optional extra is not installed. |

No API keys, credentials, cookies or personal data are bundled with Passenger.
