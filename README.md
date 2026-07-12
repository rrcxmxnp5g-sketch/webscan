# webscan

A small, **dependency-free** scanner for web services — status, TLS certificate
health, and technology fingerprinting. Built as a learning playground for
working effectively with Claude Code. Intended for **authorized recon / defensive**
use against services you own or are permitted to test.

## Run it

```bash
cd webscan
python3 -m webscan example.com https://example.org
python3 -m webscan --json --timeout 3 example.com
python3 -m webscan --file targets.txt
```

## Test it

```bash
cd webscan
python3 -m unittest discover -s tests -v
```

## Layout

```
webscan/
  webscan/
    cli.py            # argparse entry point (python -m webscan)
    scanner.py        # target parsing + concurrent orchestration
    report.py         # JSON / table rendering
    models.py         # dataclasses: Target, HttpResult, TlsResult, ScanResult
    probes/
      http.py         # status, headers, <title>
      tls.py          # certificate issuer/expiry
      fingerprint.py  # header-based tech detection (rule table)
  tests/              # stdlib unittest
```

## Ideas to build next (practice tasks)

- [ ] Add `--output report.html` with a rendered HTML summary
- [ ] Detect more technologies (add rows to `probes/fingerprint.py::_RULES`)
- [ ] Flag TLS certs expiring within N days (`--warn-expiry`)
- [ ] Rate-limit / politeness delay between requests to one host
- [ ] Parse `Content-Security-Policy` and grade header hygiene
```
