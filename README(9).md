# subdomain-probe

Subdomain discovery tool written in Go.

**Pipeline:** subfinder → wordlist + permutations → direct HTTP GET (no DNS) → screenshot live hosts

---

## Requirements

| Requirement | Notes |
|---|---|
| **Go 1.21+** | Required to build |
| **subfinder** | Optional but strongly recommended — seeds the permutation engine with real discovered subdomains |
| **chromium / google-chrome** | Optional — headless screenshots of live hosts |

---

## Install Go

```bash
# Ubuntu / Debian
sudo apt install golang-go

# macOS
brew install go

# Verify
go version
```

---

## Install subfinder (optional but recommended)

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

Make sure `$(go env GOPATH)/bin` is in your `PATH`:

```bash
export PATH=$PATH:$(go env GOPATH)/bin
```

---

## Build

```bash
# Clone / copy subdomain_probe.go to a directory, then:
go build -o subdomain_probe subdomain_probe.go
```

Produces a single static binary — no other files needed.

**Smaller binary (strip debug info):**

```bash
go build -ldflags="-s -w" -o subdomain_probe subdomain_probe.go
```

**Cross-compile for Linux from macOS:**

```bash
GOOS=linux GOARCH=amd64 go build -o subdomain_probe subdomain_probe.go
```

---

## Usage

```
subdomain_probe -d target.com [options]

Options:
  -d <domain>   Target domain (required)
  -o <dir>      Output directory  (default: ./probe_<domain>_<timestamp>)
  -t <n>        Concurrent workers  (default: 200)
  -w <file>     Extra wordlist file to append
  -s            Skip screenshots
  -v            Verbose — also print dead/no-response hosts
  -f            Fast mode — status-code only, skip title/body read
  -h            Help
```

---

## Examples

```bash
# Basic run
./subdomain_probe -d target.com

# Fastest — 300 workers, no screenshots, status-code only
./subdomain_probe -d target.com -t 300 -s -f

# With extra wordlist, 150 workers, full title extraction
./subdomain_probe -d target.com -w mylist.txt -t 150

# Show dead hosts too
./subdomain_probe -d target.com -v -s
```

---

## How it works

### Step 1 — Build wordlist

Sources are merged and deduplicated in this order:

1. `wordlist.txt` placed next to the binary (or built-in fallback list if not found)
2. Extra wordlist supplied via `-w`
3. **subfinder** — runs `subfinder -d target.com -silent -all` and extracts labels from every discovered subdomain
4. **Root permutations** — combinations of env/infra/region/version words crossed with the root domain name (e.g. `acme` → `dev-acme`, `acme-api-us`, `staging-acme-eu`, …)
5. **Discovered-seed permutations** — same engine, but seeded with real labels that subfinder found (e.g. if subfinder found `api-prod`, also try `api-prod-us`, `dev-api-prod`, `api-prod-v2`, …)

The final list is sorted alphabetically and written to `wordlists/subdomains.txt`.

### Step 2 — Generate URL list

Every label → two URLs:
```
https://label.target.com
http://label.target.com
```
Plus the root domain itself. Written to `urls/all_urls.txt`.

### Step 3 — Probe

- Fires HTTP GET directly at every URL — **no DNS lookup**
- Any HTTP response (200, 301, 403, 500, …) = alive
- Connection refused / timeout = dead
- 200 concurrent workers by default (tune with `-t`)
- Shared connection pool — TCP+TLS connections are reused across workers
- Timeouts: dial 3s · TLS 3s · headers 4s · total 7s
- Extracts: HTTP status code, page title, Server header, redirect URL, response size, elapsed time
- Screenshots live 2xx/3xx hosts with chromium headless (skippable with `-s`)

### Step 4 — Report

Generates:
- `results/live.txt` — full live results (status · title · server · redirect)
- `results/live_urls_clean.txt` — clean URL list, one per line
- `results/dead.txt` — no-response hosts
- `results/REPORT.md` — markdown summary
- `screenshots/gallery.html` — filterable browser gallery of all screenshots

---

## Output directory structure

```
probe_target_com_20240101_120000/
├── logs/
│   └── probe.log
├── results/
│   ├── live.txt
│   ├── live_urls_clean.txt
│   ├── dead.txt
│   └── REPORT.md
├── screenshots/
│   ├── gallery.html
│   └── *.png
├── urls/
│   └── all_urls.txt
└── wordlists/
    └── subdomains.txt
```

---

## Speed tuning

| Scenario | Command |
|---|---|
| Fastest first pass | `-t 300 -s -f` |
| Balanced (titles, no screenshots) | `-t 200 -s` |
| Full run with screenshots | `-t 150` |
| Slow / rate-limit sensitive target | `-t 30` |

The bottleneck is almost always network latency, not CPU. On a fast VPS you can push `-t 500+`.

---

## Custom wordlist

Place a file called `wordlist.txt` in the same directory as the binary. One label per line (just the subdomain part, not the full FQDN):

```
api
dev
staging
internal
vpn
```

The built-in list is used as fallback if no `wordlist.txt` is found.

---

## Legal

Only test domains you own or have **written authorization** to test.
