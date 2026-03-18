// subdomain_probe.go
//
// LEGAL: Only test domains you own or have written authorization to test.
//
// Build:
//   go build -o subdomain_probe subdomain_probe.go
//
// Usage:
//   ./subdomain_probe -d target.com [options]
//
// Options:
//   -d <domain>   Target domain (required)
//   -o <dir>      Output directory
//   -t <n>        Concurrent workers (default: 200)
//   -w <file>     Extra wordlist file to append
//   -s            Skip screenshots
//   -v            Verbose — also print dead hosts
//   -f            Fast mode — skip body/title read, status-code only
//   -h            Help
//
// Optional dependencies:
//   subfinder     — passive subdomain discovery (seeds permutations)
//   chromium      — headless screenshots of live hosts

package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// net.Dialer alias lets sharedTransport var-init reference it inline
type net_dialer = net.Dialer

func tlsSkipVerify() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec
}

// ─── ANSI colours ─────────────────────────────────────────────────────────────

const (
	colRed = "\033[0;31m"
	colYel = "\033[1;33m"
	colGrn = "\033[0;32m"
	colCyn = "\033[0;36m"
	colPur = "\033[0;35m"
	colWht = "\033[1;37m"
	colDim = "\033[2m"
	colBld = "\033[1m"
	colNC  = "\033[0m"
)

// ─── Embedded wordlists ────────────────────────────────────────────────────────

var envWords = []string{
	"dev", "dev1", "dev2", "dev3", "development",
	"staging", "stage", "stag", "stg",
	"test", "test1", "test2", "testing", "tst",
	"qa", "qa1", "qa2", "uat", "uat1",
	"beta", "alpha", "preprod", "pre-prod", "pre",
	"prod", "production", "live", "prd",
	"demo", "demo1", "sandbox", "sbx",
	"old", "old2", "legacy", "new", "new2",
	"backup", "bak", "tmp", "temp",
	"hotfix", "release", "rc", "canary", "green", "blue",
	"preview", "nightly", "stable",
}

var infraWords = []string{
	"api", "api2", "api3", "apis", "api-internal",
	"app", "app2", "apps", "webapp", "web", "web2", "web3",
	"www2", "www3", "m", "mobile", "wap",
	"admin", "admin2", "administrator", "administration",
	"panel", "cpanel", "whm", "control", "controlpanel",
	"dashboard", "dash", "backoffice", "bo", "manage", "mgmt",
	"portal", "console", "ui", "frontend", "backend",
	"internal", "intranet", "corp", "private", "office",
	"cdn", "cdn2", "static", "assets", "media", "img",
	"images", "image", "files", "upload", "uploads", "store",
	"mail", "mail2", "mail3", "smtp", "pop", "imap",
	"webmail", "owa", "exchange", "mx", "mx1", "mx2",
	"ftp", "sftp", "download", "downloads",
	"auth", "sso", "oauth", "login", "signin", "signup",
	"secure", "ssl", "tls", "id", "identity", "account", "accounts",
	"vpn", "vpn2", "remote", "access", "ra",
	"proxy", "lb", "gateway", "gw", "edge", "origin",
	"haproxy", "nginx", "traefik",
	"git", "gitlab", "github", "svn", "repo", "repos",
	"jenkins", "ci", "cd", "build", "deploy", "pipeline",
	"grafana", "kibana", "prometheus", "metrics", "monitor",
	"monitoring", "nagios", "zabbix", "ops", "devops", "sre",
	"api-gateway", "apigw", "microservice", "services", "svc",
	"db", "database", "mysql", "postgres", "redis", "mongo", "cache",
	"elastic", "search", "kafka", "rabbit", "queue", "mq",
	"k8s", "kubernetes", "docker", "container", "registry",
	"vault", "secrets", "kms", "cert", "certs", "pki",
	"logs", "logging", "log", "splunk", "elk",
	"analytics", "stats", "data", "report", "reports",
	"shop", "cart", "checkout", "payment", "pay", "billing",
	"support", "help", "helpdesk", "ticket", "tickets", "desk",
	"docs", "documentation", "wiki", "kb", "blog", "news", "forum",
	"status", "health", "ping", "uptime", "alive", "check",
	"socket", "ws", "wss", "websocket", "realtime", "stream",
	"affiliate", "partner", "client", "customer", "crm",
	"hr", "careers", "jobs", "legal", "compliance",
}

var numWords    = []string{"1", "2", "3", "4", "5", "01", "02", "03"}
var verWords    = []string{"v1", "v2", "v3", "v4"}
var regionWords = []string{
	"us", "us1", "us2", "eu", "eu1", "eu2",
	"uk", "de", "fr", "au", "ca", "sg", "jp", "ap",
	"east", "west", "north", "south", "central",
	"us-east", "us-east-1", "us-west", "us-west-2",
	"eu-west", "eu-west-1", "eu-central", "ap-southeast",
}

// builtinWords — fallback when no wordlist.txt is found next to the binary
var builtinWords = []string{
	"www", "api", "mail", "ftp", "smtp", "pop", "imap", "webmail", "exchange",
	"owa", "mx", "mx1", "mx2", "admin", "administrator", "panel", "backoffice",
	"bo", "management", "console", "dashboard", "dev", "dev2", "dev3",
	"development", "staging", "stage", "stage2", "test", "test2", "testing",
	"beta", "alpha", "uat", "qa", "qa2", "sandbox", "demo", "preview",
	"preprod", "prod", "production", "app", "app2", "mobile", "m", "wap",
	"static", "cdn", "assets", "img", "images", "media", "files", "uploads",
	"docs", "documentation", "help", "support", "wiki", "kb", "blog", "news",
	"forum", "shop", "store", "cart", "vpn", "remote", "access", "gateway",
	"gw", "proxy", "lb", "git", "gitlab", "jenkins", "ci", "cd", "build",
	"deploy", "repo", "svn", "grafana", "kibana", "prometheus", "monitor",
	"nagios", "zabbix", "internal", "intranet", "corp", "private", "secure",
	"auth", "sso", "oauth", "login", "register", "signup", "old", "old2",
	"legacy", "archive", "backup", "bak", "tmp", "us", "eu", "uk", "de",
	"fr", "au", "ca", "sg", "ap", "east", "west", "north", "south", "central",
	"portal", "customer", "client", "partner", "affiliate",
	"status", "health", "ping", "uptime", "check",
	"ws", "wss", "socket", "websocket", "live", "stream", "realtime",
	"api-v1", "api-v2", "api-v3", "v1", "v2", "v3", "v4",
}

// ─── DNS-label validator ───────────────────────────────────────────────────────

var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func validLabel(s string) bool {
	s = strings.ToLower(strings.Trim(s, "-. "))
	s = strings.TrimLeft(s, "*.")
	if s == "" || len(s) > 63 {
		return false
	}
	allDigits := true
	for _, c := range s {
		if c < '0' || c > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return false
	}
	return labelRe.MatchString(s)
}

// ─── Permutation engine ────────────────────────────────────────────────────────

func buildPermutations(base string) []string {
	all := append(append(append(append(envWords, infraWords...), numWords...), verWords...), regionWords...)
	joins := []string{"-", ""}

	seen := map[string]bool{}
	var out []string

	emit := func(s string) {
		s = strings.ToLower(strings.Trim(s, "-. "))
		if s == "" || seen[s] || !validLabel(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	// 1. word+base and base+word
	for _, w := range all {
		for _, j := range joins {
			emit(w + j + base)
			emit(base + j + w)
		}
	}

	// 2. numbered / versioned variants of base
	for _, n := range append(numWords, verWords...) {
		emit(base + n)
		emit(base + "-" + n)
		emit(n + "-" + base)
		emit(n + base)
	}

	// 3. env x infra combos (top 15 x top 15 = 225 combos)
	env15 := envWords
	if len(env15) > 15 {
		env15 = env15[:15]
	}
	inf15 := infraWords
	if len(inf15) > 15 {
		inf15 = inf15[:15]
	}
	for _, e := range env15 {
		for _, i := range inf15 {
			emit(e + "-" + i)
			emit(i + "-" + e)
		}
	}

	// 4. base-env-region and base-infra-region
	reg12 := regionWords
	if len(reg12) > 12 {
		reg12 = reg12[:12]
	}
	env10 := envWords
	if len(env10) > 10 {
		env10 = env10[:10]
	}
	inf10 := infraWords
	if len(inf10) > 10 {
		inf10 = inf10[:10]
	}
	for _, r := range reg12 {
		for _, e := range env10 {
			emit(base + "-" + e + "-" + r)
			emit(e + "-" + base + "-" + r)
			emit(r + "-" + base + "-" + e)
		}
		for _, i := range inf10 {
			emit(base + "-" + i + "-" + r)
			emit(r + "-" + i)
			emit(i + "-" + r)
		}
	}

	// 5. version + infra combos
	inf20 := infraWords
	if len(inf20) > 20 {
		inf20 = inf20[:20]
	}
	for _, v := range verWords {
		for _, i := range inf20 {
			emit(i + "-" + v)
			emit(v + "-" + i)
			emit(i + v)
		}
	}

	// 6. env + region direct combos
	env12 := envWords
	if len(env12) > 12 {
		env12 = env12[:12]
	}
	for _, e := range env12 {
		for _, r := range reg12 {
			emit(e + "-" + r)
			emit(r + "-" + e)
		}
	}

	return out
}

// ─── subfinder ────────────────────────────────────────────────────────────────
// Runs subfinder if present on PATH. Returns extracted subdomain labels.
// Skips gracefully with a hint if subfinder is not installed.

func runSubfinder(domain string, logW io.Writer) []string {
	sfPath, err := exec.LookPath("subfinder")
	if err != nil {
		fmt.Fprintf(logW, "%s[-]%s subfinder not found — skipping%s\n", colDim, colNC, colNC)
		fmt.Fprintf(logW, "%s    install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest%s\n", colDim, colNC)
		return nil
	}
	fmt.Fprintf(logW, "%s%s[*]%s Running subfinder for %s...\n", colPur, colBld, colNC, domain)

	out, err := exec.Command(sfPath, "-d", domain, "-silent", "-all").Output()
	if err != nil {
		fmt.Fprintf(logW, "%s[!] subfinder error: %v%s\n", colYel, err, colNC)
		return nil
	}

	suffix := "." + domain
	seen := map[string]bool{}
	var labels []string

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		// strip root domain to get only the label portion
		line = strings.TrimSuffix(line, suffix)
		line = strings.TrimSuffix(line, domain)
		if line == "" || seen[line] {
			continue
		}
		// multi-level label "a.b" -> add "a", "b", and "a-b"
		parts := strings.Split(line, ".")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" && !seen[p] && validLabel(p) {
				seen[p] = true
				labels = append(labels, p)
			}
		}
		if strings.Contains(line, ".") {
			full := strings.ReplaceAll(line, ".", "-")
			if !seen[full] && validLabel(full) {
				seen[full] = true
				labels = append(labels, full)
			}
		}
	}
	fmt.Fprintf(logW, "%s[-]%s subfinder returned %s%d%s unique labels\n", colDim, colNC, colGrn, len(labels), colNC)
	return labels
}

// ─── Discovered-seed permutations ─────────────────────────────────────────────
// Takes real labels found by subfinder and builds extra permutations from them.
// e.g. if "api-prod" was found -> also try api-prod-us, dev-api-prod, etc.

func buildDiscoveredPermutations(discovered []string) []string {
	seen := map[string]bool{}
	var out []string

	emit := func(s string) {
		s = strings.ToLower(strings.Trim(s, "-. "))
		if s == "" || seen[s] || !validLabel(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	// cap at 60 seeds to avoid combinatorial explosion
	seeds := discovered
	if len(seeds) > 60 {
		seeds = seeds[:60]
	}

	for _, seed := range seeds {
		for _, e := range envWords[:10] {
			emit(seed + "-" + e)
			emit(e + "-" + seed)
		}
		for _, r := range regionWords[:8] {
			emit(seed + "-" + r)
			emit(r + "-" + seed)
		}
		for _, v := range verWords {
			emit(seed + "-" + v)
			emit(seed + v)
		}
		for _, n := range numWords[:4] {
			emit(seed + n)
			emit(seed + "-" + n)
		}
	}
	return out
}

// ─── Step 1 — Build wordlist ───────────────────────────────────────────────────

func buildWordlist(domain, masterWL, extraWL string, logW io.Writer) {
	fmt.Fprintf(logW, "\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s  STEP 1 — WORDLIST + PERMUTATIONS%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n\n", colBld, colCyn, colNC)

	seen := map[string]bool{}
	var labels []string

	add := func(words []string, source string) int {
		count := 0
		for _, w := range words {
			w = strings.ToLower(strings.TrimLeft(strings.TrimSpace(w), "*."))
			if w == "" || seen[w] || !validLabel(w) {
				continue
			}
			seen[w] = true
			labels = append(labels, w)
			count++
		}
		if source != "" {
			fmt.Fprintf(logW, "%s[-]%s + %-42s (%d new labels)\n", colDim, colNC, source, count)
		}
		return count
	}

	// 1. Local wordlist.txt (next to binary) or built-in fallback
	exe, _ := os.Executable()
	localWL := filepath.Join(filepath.Dir(exe), "wordlist.txt")
	if data, err := os.ReadFile(localWL); err == nil {
		add(strings.Split(string(data), "\n"), "local wordlist: "+localWL)
	} else {
		fmt.Fprintf(logW, "%s[!] No wordlist.txt found — using built-in list%s\n", colYel, colNC)
		add(builtinWords, "built-in wordlist")
	}

	// 2. User-supplied extra wordlist (-w flag)
	if extraWL != "" {
		if data, err := os.ReadFile(extraWL); err == nil {
			add(strings.Split(string(data), "\n"), "user wordlist: "+extraWL)
		} else {
			fmt.Fprintf(logW, "%s[!] Extra wordlist not found: %s%s\n", colYel, extraWL, colNC)
		}
	}

	// 3. subfinder passive discovery — real subdomains seed the permutation engine
	sfLabels := runSubfinder(domain, logW)
	add(sfLabels, "subfinder")

	// 4. Permutations from root domain name
	fmt.Fprintf(logW, "\n%s%s[*]%s Running permutation engine...\n", colPur, colBld, colNC)
	base := strings.SplitN(domain, ".", 2)[0]
	n1 := add(buildPermutations(base), "")
	fmt.Fprintf(logW, "%s[-]%s + root permutations                    (%d new labels)\n", colDim, colNC, n1)

	// 5. Permutations seeded from subfinder-discovered labels
	if len(sfLabels) > 0 {
		n2 := add(buildDiscoveredPermutations(sfLabels), "")
		fmt.Fprintf(logW, "%s[-]%s + subfinder-seeded permutations        (%d new labels)\n", colDim, colNC, n2)
	}

	// 6. Sort final list alphabetically
	sort.Strings(labels)

	// 7. Write master wordlist
	f, err := os.Create(masterWL)
	if err != nil {
		fmt.Fprintf(logW, "%s[!] Cannot write wordlist: %v%s\n", colRed, err, colNC)
		return
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	for _, l := range labels {
		fmt.Fprintln(bw, l)
	}
	bw.Flush()

	fmt.Fprintf(logW, "\n  %s%sWordlist ready: %d unique subdomain labels%s\n", colGrn, colBld, len(labels), colNC)
}

// ─── Step 2 — Generate URL list ───────────────────────────────────────────────

func buildURLs(domain, masterWL, urlFile string, logW io.Writer) {
	fmt.Fprintf(logW, "\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s  STEP 2 — GENERATING URL LIST%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n\n", colBld, colCyn, colNC)

	f, err := os.Open(masterWL)
	if err != nil {
		fmt.Fprintf(logW, "%s[!] Cannot open wordlist: %v%s\n", colRed, err, colNC)
		return
	}
	defer f.Close()

	out, err := os.Create(urlFile)
	if err != nil {
		fmt.Fprintf(logW, "%s[!] Cannot create URL file: %v%s\n", colRed, err, colNC)
		return
	}
	defer out.Close()

	bw := bufio.NewWriter(out)
	// root domain first
	fmt.Fprintf(bw, "https://%s\n", domain)
	fmt.Fprintf(bw, "http://%s\n", domain)

	seen := map[string]bool{domain: true}
	count := 2
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		label := strings.ToLower(strings.TrimLeft(strings.TrimSpace(sc.Text()), "*."))
		label = strings.TrimSuffix(label, "."+domain)
		if label == "" || seen[label] {
			continue
		}
		seen[label] = true
		fmt.Fprintf(bw, "https://%s.%s\n", label, domain)
		fmt.Fprintf(bw, "http://%s.%s\n", label, domain)
		count += 2
	}
	bw.Flush()

	fmt.Fprintf(logW, "  %s%sURL list: %d targets%s\n", colGrn, colBld, count, colNC)
	fmt.Fprintf(logW, "  %s(http + https — no www variants)%s\n", colDim, colNC)
}

// ─── Step 3 — Probe ───────────────────────────────────────────────────────────

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

var titleRe = regexp.MustCompile(`(?i)<title[^>]*>([^<]{0,200})`)

type probeResult struct {
	url       string
	code      int
	finalURL  string
	title     string
	server    string
	sizeBytes int64
	elapsed   time.Duration
	alive     bool
}

// sharedTransport — one transport reused by all goroutines.
// Tight dial/TLS timeouts (3s) so dead hosts fail fast.
// Large pool so 200+ workers never queue for a connection slot.
var sharedTransport = &http.Transport{
	DialContext:           (&net_dialer{Timeout: 3 * time.Second, KeepAlive: 0}).DialContext,
	TLSHandshakeTimeout:   3 * time.Second,
	ResponseHeaderTimeout: 4 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
	DisableKeepAlives:     false,
	MaxIdleConns:          1024,
	MaxIdleConnsPerHost:   8,
	IdleConnTimeout:       30 * time.Second,
	TLSClientConfig:       tlsSkipVerify(),
}

// sharedClient — built once, safe for concurrent use.
var sharedClient = &http.Client{
	Timeout: 7 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	},
	Transport: sharedTransport,
}

func probeOne(rawURL, domain string, fastMode bool) probeResult {
	res := probeResult{url: rawURL}

	stripped := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	host := strings.SplitN(stripped, "/", 2)[0]
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return res
	}

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return res
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json,*/*;q=0.9")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	start := time.Now()
	resp, err := sharedClient.Do(req)
	res.elapsed = time.Since(start)
	if err != nil {
		return res
	}
	defer resp.Body.Close()

	res.alive    = true
	res.code     = resp.StatusCode
	res.finalURL = resp.Request.URL.String()
	res.server   = resp.Header.Get("Server")

	// Fast mode: skip body, just record the status code
	if fastMode {
		io.Copy(io.Discard, resp.Body) //nolint
		return res
	}

	// Read at most 8 KB — title is always near the top
	bodyBuf, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	res.sizeBytes = int64(len(bodyBuf))
	io.Copy(io.Discard, resp.Body) //nolint

	if m := titleRe.FindSubmatch(bodyBuf); m != nil {
		t := strings.TrimSpace(string(m[1]))
		t = strings.ReplaceAll(t, "\r", "")
		t = strings.ReplaceAll(t, "\n", " ")
		if len(t) > 80 {
			t = t[:80]
		}
		res.title = t
	}
	return res
}

func screenshot(rawURL, snapPath string) {
	chrome, err := exec.LookPath("chromium")
	if err != nil {
		chrome, err = exec.LookPath("chromium-browser")
	}
	if err != nil {
		chrome, err = exec.LookPath("google-chrome")
	}
	if err != nil {
		if _, e := exec.LookPath("cutycapt"); e == nil {
			exec.Command("cutycapt", "--url="+rawURL, "--out="+snapPath, "--delay=3000", "--max-wait=15000").Run() //nolint
		} else if _, e := exec.LookPath("wkhtmltoimage"); e == nil {
			exec.Command("wkhtmltoimage", "--quiet", "--no-stop-slow-scripts", rawURL, snapPath).Run() //nolint
		}
		return
	}
	exec.Command(chrome, //nolint
		"--headless=new", "--no-sandbox", "--disable-gpu",
		"--disable-dev-shm-usage", "--disable-setuid-sandbox",
		"--window-size=1366,768", "--screenshot="+snapPath,
		"--timeout=15000", "--ignore-certificate-errors", rawURL,
	).Run()
}

func codeColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return colGrn
	case code >= 300 && code < 400:
		return colCyn
	case code >= 400 && code < 500:
		return colYel
	case code >= 500:
		return colRed
	default:
		return colDim
	}
}

func runProbes(domain, urlFile, outputDir string, threads int, skipShots, verbose, fastMode bool, logW io.Writer) {
	fmt.Fprintf(logW, "\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s  STEP 3 — PROBING EVERY URL (direct GET, no DNS)%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n\n", colBld, colCyn, colNC)

	f, err := os.Open(urlFile)
	if err != nil {
		fmt.Fprintf(logW, "%s[!] Cannot open URL file: %v%s\n", colRed, err, colNC)
		return
	}
	var urls []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if u := strings.TrimSpace(sc.Text()); u != "" {
			urls = append(urls, u)
		}
	}
	f.Close()

	total   := len(urls)
	snapStr := colGrn + "on" + colNC
	if skipShots {
		snapStr = colYel + "off" + colNC
	}
	fastStr := colDim + "off" + colNC
	if fastMode {
		fastStr = colYel + "on (status-code only)" + colNC
	}
	fmt.Fprintf(logW, "  %s[-]%s Total URLs : %s%d%s\n", colDim, colNC, colWht, total, colNC)
	fmt.Fprintf(logW, "  %s[-]%s Workers    : %s%d%s\n", colDim, colNC, colWht, threads, colNC)
	fmt.Fprintf(logW, "  %s[-]%s Timeout    : %s7s%s per URL\n", colDim, colNC, colWht, colNC)
	fmt.Fprintf(logW, "  %s[-]%s Screenshots: %s\n", colDim, colNC, snapStr)
	fmt.Fprintf(logW, "  %s[-]%s Fast mode  : %s\n", colDim, colNC, fastStr)
	fmt.Fprintf(logW, "  %s[-]%s DNS        : %sskipped — direct HTTP%s\n\n", colDim, colNC, colYel, colNC)

	liveFile := filepath.Join(outputDir, "results", "live.txt")
	deadFile := filepath.Join(outputDir, "results", "dead.txt")
	snapDir  := filepath.Join(outputDir, "screenshots")

	var liveMu, deadMu sync.Mutex
	var liveCount, deadCount, snapCount int64

	sem  := make(chan struct{}, threads)
	var wg sync.WaitGroup
	var done int64

	for _, rawURL := range urls {
		wg.Add(1)
		sem <- struct{}{}
		go func(u string) {
			defer wg.Done()
			defer func() { <-sem }()

			r := probeOne(u, domain, fastMode)

			n := atomic.AddInt64(&done, 1)
			if n%500 == 0 {
				fmt.Printf("  %s[%d/%d done...]%s\n", colDim, n, total, colNC)
			}

			if !r.alive {
				if verbose {
					fmt.Printf("%s  [---] %s  (no response)%s\n", colDim, u, colNC)
				}
				deadMu.Lock()
				appendLine(deadFile, u)
				deadMu.Unlock()
				atomic.AddInt64(&deadCount, 1)
				return
			}

			redir := ""
			if r.finalURL != "" && r.finalURL != u {
				redir = "  ->  " + r.finalURL
			}
			line := fmt.Sprintf("%s [%d] \"%s\" server:%s size:%db time:%.2fs%s",
				u, r.code, r.title, r.server, r.sizeBytes, r.elapsed.Seconds(), redir)

			col := codeColor(r.code)
			titleShort := r.title
			if len(titleShort) > 50 {
				titleShort = titleShort[:50]
			}
			fmt.Printf("%s  [%d]%s %-55s  %s\"%s\"%s\n", col, r.code, colNC, u, colDim, titleShort, colNC)

			liveMu.Lock()
			appendLine(liveFile, line)
			liveMu.Unlock()
			atomic.AddInt64(&liveCount, 1)

			// Screenshot 2xx / 3xx
			if !skipShots && r.code >= 200 && r.code < 400 {
				snapPath := filepath.Join(snapDir, safeName(u)+".png")
				screenshot(u, snapPath)
				if fi, err := os.Stat(snapPath); err == nil && fi.Size() > 0 {
					fmt.Printf("    %s[SNAP]%s %s\n", colCyn, colNC, snapPath)
					atomic.AddInt64(&snapCount, 1)
				}
			}
		}(rawURL)
	}
	wg.Wait()

	sortFile(liveFile)
	sortFile(deadFile)

	fmt.Fprintf(logW, "\n  %s%sLive: %d%s  Dead: %d  Snaps: %d\n",
		colGrn, colBld, liveCount, colNC, deadCount, snapCount)
}

// ─── Step 4 — Report + HTML gallery ───────────────────────────────────────────

func generateReport(domain, outputDir string, logW io.Writer) {
	fmt.Fprintf(logW, "\n%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s  STEP 4 — REPORT + SCREENSHOT GALLERY%s\n", colBld, colCyn, colNC)
	fmt.Fprintf(logW, "%s%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n\n", colBld, colCyn, colNC)

	liveFile  := filepath.Join(outputDir, "results", "live.txt")
	deadFile  := filepath.Join(outputDir, "results", "dead.txt")
	masterWL  := filepath.Join(outputDir, "wordlists", "subdomains.txt")
	urlFile   := filepath.Join(outputDir, "urls", "all_urls.txt")
	snapDir   := filepath.Join(outputDir, "screenshots")
	reportMD  := filepath.Join(outputDir, "results", "REPORT.md")
	cleanURLs := filepath.Join(outputDir, "results", "live_urls_clean.txt")

	liveCount := countLines(liveFile)
	deadCount := countLines(deadFile)
	wlCount   := countLines(masterWL)
	urlCount  := countLines(urlFile)

	// Extract clean URL list
	if data, err := os.ReadFile(liveFile); err == nil {
		urlExtRe := regexp.MustCompile(`https?://[^\s]+`)
		seen := map[string]bool{}
		var clean []string
		for _, m := range urlExtRe.FindAll(data, -1) {
			s := string(m)
			if !seen[s] {
				seen[s] = true
				clean = append(clean, s)
			}
		}
		sort.Strings(clean)
		os.WriteFile(cleanURLs, []byte(strings.Join(clean, "\n")+"\n"), 0644) //nolint
	}

	snaps, _ := filepath.Glob(filepath.Join(snapDir, "*.png"))
	sort.Strings(snaps)
	snapCount := len(snaps)

	liveLines, _ := os.ReadFile(cleanURLs)
	liveRaw, _   := os.ReadFile(liveFile)
	liveHead := string(liveRaw)
	if lines := strings.Split(liveHead, "\n"); len(lines) > 200 {
		liveHead = strings.Join(lines[:200], "\n")
	}

	md := fmt.Sprintf(`# Subdomain Probe — %s
**Date:** %s
**Method:** Direct HTTP GET (no DNS)

## Stats
| | |
|---|---|
| Wordlist labels | %d |
| Total URLs probed | %d |
| Live | **%d** |
| Dead / no response | %d |
| Screenshots | %d |

## Live subdomains
`+"```"+`
%s
`+"```"+`

## Full live output (status · title · server)
`+"```"+`
%s
`+"```"+`

## Output files
- `+"`results/live.txt`"+`              full live results
- `+"`results/live_urls_clean.txt`"+`   clean URL list
- `+"`results/dead.txt`"+`              no-response hosts
- `+"`screenshots/`"+`                  PNG screenshots
- `+"`screenshots/gallery.html`"+`      browser gallery
- `+"`wordlists/subdomains.txt`"+`      full wordlist used
- `+"`urls/all_urls.txt`"+`             full URL list
`,
		domain, time.Now().Format(time.RFC1123),
		wlCount, urlCount, liveCount, deadCount, snapCount,
		strings.TrimSpace(string(liveLines)),
		strings.TrimSpace(liveHead),
	)
	os.WriteFile(reportMD, []byte(md), 0644) //nolint

	gallery := filepath.Join(snapDir, "gallery.html")
	generateGallery(domain, gallery, liveFile, snaps)
	fmt.Fprintf(logW, "%s[+]%s Gallery -> %s\n", colGrn, colNC, gallery)

	fmt.Printf("\n%s%s+=========================================================+%s\n", colBld, colGrn, colNC)
	fmt.Printf("%s%s|   PROBE COMPLETE                                        |%s\n", colBld, colGrn, colNC)
	fmt.Printf("%s%s+=========================================================+%s\n\n", colBld, colGrn, colNC)
	fmt.Printf("  %sDomain:%s       %s%s%s\n", colBld, colNC, colWht, domain, colNC)
	fmt.Printf("  %sWordlist:%s     %s%d%s labels -> %d URLs\n\n", colBld, colNC, colWht, wlCount, colNC, urlCount)
	fmt.Printf("  %s%sLive:%s         %s%s%d%s\n", colGrn, colBld, colNC, colGrn, colBld, liveCount, colNC)
	fmt.Printf("  %sDead:%s         %d\n", colDim, colNC, deadCount)
	fmt.Printf("  %sScreenshots:%s  %d\n\n", colCyn, colNC, snapCount)
	fmt.Printf("  %sLive results:%s %s%s%s\n", colBld, colNC, colWht, liveFile, colNC)
	fmt.Printf("  %sClean URLs:%s   %s%s%s\n", colBld, colNC, colWht, cleanURLs, colNC)
	if snapCount > 0 {
		fmt.Printf("  %sGallery:%s      %s%s%s\n", colBld, colNC, colWht, gallery, colNC)
	}
	fmt.Printf("  %sReport:%s       %s%s%s\n\n", colBld, colNC, colWht, reportMD, colNC)
}

// ─── HTML gallery template ─────────────────────────────────────────────────────

const galleryTmpl = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gallery -- {{.Domain}}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0a0c10;color:#e2e8f0;font-family:monospace;padding:24px}
h1{color:#00e5ff;font-size:18px;margin-bottom:6px}
.sub{color:#8892a4;font-size:12px;margin-bottom:24px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));gap:14px}
.card{background:#141720;border:1px solid #1e2433;border-radius:8px;overflow:hidden;transition:border-color .2s}
.card:hover{border-color:#00e5ff}
.card a{display:block}
.card img{width:100%;display:block;height:220px;object-fit:cover;object-position:top}
.label{padding:8px 12px;font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.label a{color:#00e5ff;text-decoration:none}
.code{display:inline-block;padding:1px 6px;border-radius:3px;font-size:10px;margin-right:6px;font-weight:700}
.c2{background:#143d14;color:#69ff47}.c3{background:#0d3040;color:#00e5ff}
.c4{background:#3d3000;color:#ffbb00}.c5{background:#3d0000;color:#ff4444}
input{background:#141720;border:1px solid #1e2433;color:#e2e8f0;padding:8px 14px;
      border-radius:6px;width:100%;max-width:500px;font-family:monospace;font-size:13px;margin-bottom:20px}
</style>
</head>
<body>
<h1>Screenshots -- {{.Domain}}</h1>
<div class='sub'>{{.Date}} &nbsp;&middot;&nbsp; {{.SnapCount}} screenshots</div>
<input type='text' id='filter' placeholder='Filter by URL...'
  oninput="document.querySelectorAll('.card').forEach(c=>{c.style.display=c.dataset.url.includes(this.value)?'':'none'})">
<div class="grid" id="grid">
{{range .Snaps}}
<div class="card" data-url="{{.URL}}">
  <a href="../results/live.txt" target="_blank">
    <img src="{{.File}}" alt="{{.URL}}" loading="lazy" onerror="this.style.display='none'">
  </a>
  <div class="label">
    {{if .Code}}<span class="code {{.CodeClass}}">{{.Code}}</span>{{end}}
    <a href="{{.URL}}" target="_blank">{{.URL}}</a>
  </div>
</div>
{{end}}
</div>
</body>
</html>`

type snapEntry struct {
	File      string
	URL       string
	Code      string
	CodeClass string
}

type galleryData struct {
	Domain    string
	Date      string
	SnapCount int
	Snaps     []snapEntry
}

func generateGallery(domain, galleryPath, liveFile string, snaps []string) {
	codeRe  := regexp.MustCompile(`\[(\d{3})\]`)
	codeMap := map[string]string{}
	if data, err := os.ReadFile(liveFile); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			if m := codeRe.FindStringSubmatch(line); m != nil {
				codeMap[fields[0]] = m[1]
			}
		}
	}

	var entries []snapEntry
	for _, snap := range snaps {
		fi, err := os.Stat(snap)
		if err != nil || fi.Size() == 0 {
			continue
		}
		bname    := strings.TrimSuffix(filepath.Base(snap), ".png")
		guessURL := bname
		guessURL  = strings.Replace(guessURL, "_https___", "https://", 1)
		guessURL  = strings.Replace(guessURL, "_http___",  "http://",  1)
		guessURL  = strings.Replace(guessURL, "_https__",  "https://", 1)
		guessURL  = strings.Replace(guessURL, "_http__",   "http://",  1)
		guessURL  = strings.ReplaceAll(guessURL, "_", ".")

		code      := codeMap[guessURL]
		codeClass := "c2"
		if len(code) > 0 {
			switch code[0] {
			case '3':
				codeClass = "c3"
			case '4':
				codeClass = "c4"
			case '5':
				codeClass = "c5"
			}
		}
		entries = append(entries, snapEntry{
			File: filepath.Base(snap), URL: guessURL,
			Code: code, CodeClass: codeClass,
		})
	}

	tmpl := template.Must(template.New("gallery").Parse(galleryTmpl))
	gf, err := os.Create(galleryPath)
	if err != nil {
		return
	}
	defer gf.Close()
	tmpl.Execute(gf, galleryData{ //nolint
		Domain: domain, Date: time.Now().Format(time.RFC1123),
		SnapCount: len(entries), Snaps: entries,
	})
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func appendLine(path, line string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
}

func sortFile(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	sort.Strings(lines)
	var deduped []string
	prev := ""
	for _, l := range lines {
		if l != prev && l != "" {
			deduped = append(deduped, l)
			prev = l
		}
	}
	os.WriteFile(path, []byte(strings.Join(deduped, "\n")+"\n"), 0644) //nolint
}

func safeName(u string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	s = strings.NewReplacer("/", "_", ":", "_", "?", "_", "=", "_", "&", "_", ".", "_").Replace(s)
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ─── Banner ────────────────────────────────────────────────────────────────────

func banner(domain, outputDir string, threads int, skipShots bool) {
	fmt.Print("\033[H\033[2J")
	fmt.Printf("%s%s", colCyn, colBld)
	fmt.Println("  +========================================================+")
	fmt.Println("  |  SUBDOMAIN-PROBE v2.0  (Go)                            |")
	fmt.Println("  |  subfinder -> wordlist -> permutations -> GET -> snap   |")
	fmt.Println("  |  No DNS lookup -- direct HTTP to every URL             |")
	fmt.Println("  +========================================================+")
	fmt.Printf("%s\n", colNC)
	fmt.Printf("  %sDomain:%s       %s%s%s\n", colBld, colNC, colWht, domain, colNC)
	fmt.Printf("  %sOutput:%s       %s%s%s\n", colBld, colNC, colWht, outputDir, colNC)
	fmt.Printf("  %sWorkers:%s      %s%d%s\n", colBld, colNC, colWht, threads, colNC)
	snapLabel := colGrn + "enabled" + colNC
	if skipShots {
		snapLabel = colYel + "disabled (-s)" + colNC
	}
	fmt.Printf("  %sScreenshots:%s  %s\n", colBld, colNC, snapLabel)
	fmt.Printf("  %sDNS:%s          %sskipped -- direct GET only%s\n\n", colBld, colNC, colYel, colNC)
}

// ─── Usage ─────────────────────────────────────────────────────────────────────

func usage() {
	fmt.Printf("\n%sSUBDOMAIN-PROBE v2.0 (Go)%s\n", colBld, colNC)
	fmt.Println("  subfinder -> wordlist -> permutations -> direct GET -> screenshot")
	fmt.Println()
	fmt.Println("  Usage:")
	fmt.Println("    subdomain_probe -d target.com [options]")
	fmt.Println()
	fmt.Println("  Options:")
	fmt.Println("    -d <domain>   Target domain (required)")
	fmt.Println("    -o <dir>      Output directory (default: ./probe_<domain>_<ts>)")
	fmt.Println("    -t <n>        Concurrent workers  (default: 200)")
	fmt.Println("    -w <file>     Extra wordlist file to append")
	fmt.Println("    -s            Skip screenshots")
	fmt.Println("    -v            Verbose -- also print dead hosts")
	fmt.Println("    -f            Fast mode -- status-code only, skip title/body read")
	fmt.Println("    -h            Help")
	fmt.Println()
	fmt.Println("  Examples:")
	fmt.Println("    subdomain_probe -d target.com")
	fmt.Println("    subdomain_probe -d target.com -t 300 -s -f")
	fmt.Println("    subdomain_probe -d target.com -w mylist.txt -t 150")
	fmt.Println()
	os.Exit(0)
}

// ─── Main ──────────────────────────────────────────────────────────────────────

func main() {
	domain    := flag.String("d", "",   "Target domain (required)")
	outputDir := flag.String("o", "",   "Output directory")
	threads   := flag.Int("t",   200,   "Concurrent workers")
	extraWL   := flag.String("w", "",   "Extra wordlist file")
	skipShots := flag.Bool("s",  false, "Skip screenshots")
	verbose   := flag.Bool("v",  false, "Verbose -- also print dead hosts")
	fastMode  := flag.Bool("f",  false, "Fast mode -- status-code only")
	help      := flag.Bool("h",  false, "Help")
	flag.Parse()

	if *help || *domain == "" {
		usage()
	}

	d := strings.ToLower(*domain)
	d  = strings.TrimPrefix(d, "www.")

	ts     := time.Now().Format("20060102_150405")
	outDir := *outputDir
	if outDir == "" {
		outDir = fmt.Sprintf("./probe_%s_%s", strings.ReplaceAll(d, ".", "_"), ts)
	}

	for _, sub := range []string{"wordlists", "urls", "results", "screenshots", "logs"} {
		os.MkdirAll(filepath.Join(outDir, sub), 0755) //nolint
	}

	logFile, _ := os.Create(filepath.Join(outDir, "logs", "probe.log"))
	logW := io.MultiWriter(os.Stdout, logFile)
	defer logFile.Close()

	masterWL := filepath.Join(outDir, "wordlists", "subdomains.txt")
	urlFile  := filepath.Join(outDir, "urls", "all_urls.txt")

	banner(d, outDir, *threads, *skipShots)
	buildWordlist(d, masterWL, *extraWL, logW)                              // Step 1
	buildURLs(d, masterWL, urlFile, logW)                                   // Step 2
	runProbes(d, urlFile, outDir, *threads, *skipShots, *verbose, *fastMode, logW) // Step 3
	generateReport(d, outDir, logW)                                         // Step 4
}
