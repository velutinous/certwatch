# certwatch

**Watch TLS certificates and domain registrations for expiry — and warn before they lapse.**

An expired certificate takes a site down with no warning; a lapsed domain can lose it entirely. certwatch connects to your hosts, reads each certificate, optionally checks the domain's registration, and tells you how many days are left with a plain status. Non-zero exit when anything is close, so it drops straight into cron or CI.

It reads the certificate **from the raw DER bytes with a from-scratch X.509 parser** — no OpenSSL, no `node-forge`, **zero dependencies.**

**[Live demo — paste a certificate and read it in your browser →](https://velutinous.github.io/certwatch/demo/)**

```
$ certwatch --domains privateparty.cc www.example.org
[ok ] privateparty.cc  cert expires 2027-03-01  (85d)  — Let's Encrypt
[ok ] privateparty.cc  domain expires 2027-08-14  (251d)
[WARN] www.example.org  cert expires 2026-12-30  (24d)  — DigiCert Inc
```

## Install

```bash
npm install -g certwatch     # or: npx certwatch example.com
```

Needs Node 20+. No other dependencies.

## Use it

```bash
certwatch example.com www.example.org     # check certificates
certwatch --domains example.com           # also check domain registration (RDAP)
certwatch --warning 45 --critical 10 ...  # tune the thresholds (days)
certwatch --json example.com              # machine-readable output
```

The exit code is `1` when any target is **critical** or **expired**, otherwise `0` — so a cron line that mails on failure, or a CI gate, just works:

```cron
0 7 * * *  certwatch --domains example.com || mail -s "cert expiring" ops@example.com
```

### In GitHub Actions

Run it on a schedule and let the job fail when something is about to expire:

```yaml
on:
  schedule: [{ cron: "0 7 * * *" }]
jobs:
  certs:
    runs-on: ubuntu-latest
    steps:
      - uses: velutinous/certwatch@v1
        with:
          hosts: example.com www.example.org
          domains: "true"
          warning: "30"
          critical: "7"
```

## As a library

```js
import { fetchCertificate, lookupDomain, daysRemaining, classify } from "certwatch";

const cert = await fetchCertificate("example.com");
console.log(cert.subject.CN, cert.san, cert.notAfter);
console.log(classify(daysRemaining(cert.notAfter)));   // "ok" | "warning" | "critical" | "expired"

const dom = await lookupDomain("example.com");         // RDAP registration expiry
```

The parser is pure and runs in the browser too (that is what the demo does):

```js
import { parseCertificate } from "certwatch/x509";
const { subject, issuer, serialNumber, notBefore, notAfter, san } = parseCertificate(pemString);
```

## How it works

| Piece | What it does |
| --- | --- |
| `lib/x509.js` | From-scratch X.509 / DER (ASN.1) parser. Walks tag–length–value by hand to pull subject, issuer, serial, validity and subjectAltNames. Browser-safe, no `Buffer`. |
| `lib/status.js` | Pure day-counting and `ok`/`warning`/`critical`/`expired` classification. You pass the clock, so it is fully testable. |
| `lib/tls.js` | Opens a real TLS socket and reads the leaf certificate (Node only; `node:tls` is imported lazily so the browser build never touches it). |
| `lib/rdap.js` | Domain registration expiry via **RDAP** (RFC 9083, the JSON successor to WHOIS). A pure parser plus a `fetch` lookup. |
| `bin/certwatch.js` | The CLI. |

The X.509 parser reads what the certificate **says** — subject, names, dates. It does **not** verify the signature or the chain; validating trust is your TLS stack's job. certwatch is a watchman for expiry, not a validator.

## What it is not

- **Not a CA or a validator.** It won't tell you a certificate is *trusted*, only what it contains and when it ends.
- **Not a full ASN.1 library.** It parses the fields a monitor needs, not every extension.
- RDAP coverage depends on the registry; a few TLDs still expose only legacy WHOIS, which certwatch does not scrape.

## Tests

```bash
node --test
```

Covers the DER parser against a fixture certificate with known fields, the day/threshold logic (including the day-boundary edge cases), and RDAP parsing. Zero dependencies, so there is nothing to install first.

## License

MIT
