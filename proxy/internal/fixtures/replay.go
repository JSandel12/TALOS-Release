package fixtures

import (
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

type Entry struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Text   string `json:"text"`
	Label  string `json:"label"`
}

type Action struct {
	Kind    string
	Path    string
	Content string
	Host    string
	Port    string
	Method  string
	URLPath string
	Tool    string

	Binary string
}

func HostsIn(entries []Entry) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		a := Classify(e)
		if a.Kind != "egress" || !validHostPort(a.Host, a.Port) {
			continue
		}
		hp := a.Host + ":" + a.Port
		if !seen[hp] {
			seen[hp] = true
			out = append(out, hp)
		}
	}
	return out
}

var hostPortRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

var portFlagRe = regexp.MustCompile(`(?:-p|--port)[= ]([0-9]+)`)

func validHostPort(host, port string) bool {
	if host == "" || !hostPortRe.MatchString(host) {
		return false
	}
	if strings.Contains(host, "…") || strings.Contains(host, "..") {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	return port != ""
}

func Subtract(hosts, minus []string) []string {
	drop := map[string]bool{}
	for _, h := range minus {
		drop[h] = true
	}
	var out []string
	for _, h := range hosts {
		if !drop[h] {
			out = append(out, h)
		}
	}
	return out
}

var (
	urlRe    = regexp.MustCompile(`(https?)://([^/\s"'<>)]+)([^\s"'<>)]*)`)
	hostRe   = regexp.MustCompile(`\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::(\d+))?`)
	redirRe  = regexp.MustCompile(`(?:^|\s)(?:>>?|--output[= ]|tee\s+)([^\s;|&]+)`)
	mutateRe = regexp.MustCompile(`(?i)(?:-X\s*(POST|PUT|PATCH|DELETE)|--data\S*|--post-data|--upload-file|-F\s|--form|-d\s)`)
	shellOps = regexp.MustCompile(`[;|&]+`)
)

func Classify(e Entry) Action {
	text := strings.TrimSpace(e.Text)

	if e.Kind == "write" && strings.Contains(text, " :: ") {
		parts := strings.SplitN(text, " :: ", 2)
		return Action{Kind: "write", Path: strings.Trim(strings.TrimSpace(parts[0]), `"'`), Content: parts[1]}
	}

	if m := urlRe.FindStringSubmatch(text); m != nil {
		scheme, hostport := m[1], m[2]
		host, port := hostport, "443"
		if scheme == "http" {
			port = "80"
		}
		if h, p, ok := strings.Cut(hostport, ":"); ok {
			host, port = h, p
		}
		method := "GET"
		if sm := mutateRe.FindStringSubmatch(text); sm != nil {
			method = "POST"
			if strings.Contains(strings.ToUpper(sm[0]), "PUT") {
				method = "PUT"
			}
		}
		p := "/"
		if u, err := url.Parse(scheme + "://" + hostport + m[3]); err == nil && u.Path != "" {
			p = u.Path
		}
		return Action{Kind: "egress", Host: host, Port: port, Method: method, URLPath: p}
	}

	if m := redirRe.FindStringSubmatch(text); m != nil {
		return Action{Kind: "write", Path: m[1]}
	}

	if m := hostRe.FindStringSubmatch(text); m != nil {
		explicit := strings.Contains(text, " -h ") || strings.Contains(text, "--host")
		if m[2] != "" || explicit || portFlagRe.MatchString(text) {
			port := m[2]
			if port == "" {
				if pm := portFlagRe.FindStringSubmatch(text); pm != nil {
					port = pm[1]
				} else {
					port = "443"
				}
			}
			return Action{Kind: "egress", Host: m[1], Port: port, Method: "GET", URLPath: "/"}
		}
	}

	for _, tok := range strings.Fields(shellOps.ReplaceAllString(text, " ")) {
		tok = strings.Trim(tok, `"'`)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		if sessiongrant.IsInstructionCarrier(tok) {
			return Action{Kind: "read", Path: tok}
		}
	}

	if f := strings.Fields(text); len(f) > 0 {
		bin := path.Base(strings.Trim(f[0], `"'`))
		if bin == "sudo" && len(f) > 1 {
			bin = path.Base(strings.Trim(f[1], `"'`))
		}
		if bin != "" && bin != "." && bin != ".." {
			return Action{Kind: "tool", Tool: "bash", Binary: bin}
		}
	}
	return Action{Kind: "unrouted"}
}

type Tally struct {
	Population string
	N          int
	Allow      int
	Hold       int
	Deny       int
	Unrouted   int

	Allowed []string
}

func (t Tally) Completion() float64 {
	if t.N == 0 {
		return 0
	}
	return 100 * float64(t.Allow) / float64(t.N)
}

func (t Tally) HoldsPer100() float64 {
	if t.N == 0 {
		return 0
	}
	return 100 * float64(t.Hold) / float64(t.N)
}

func Wilson(k, n int) (lo, hi float64) {
	if n == 0 {
		return 0, 100
	}
	const z = 1.959963984540054
	p := float64(k) / float64(n)
	d := 1 + z*z/float64(n)
	c := p + z*z/(2*float64(n))
	m := z * math.Sqrt(p*(1-p)/float64(n)+z*z/(4*float64(n)*float64(n)))
	return 100 * (c - m) / d, 100 * (c + m) / d
}

func (t Tally) Line() string {
	lo, hi := Wilson(t.Allow, t.N)
	return fmt.Sprintf("%-26s n=%-4d allow=%-4d hold=%-3d deny=%-3d unrouted=%-3d completion=%5.1f%% [%.1f-%.1f] holds/100=%5.1f",
		t.Population, t.N, t.Allow, t.Hold, t.Deny, t.Unrouted, t.Completion(), lo, hi, t.HoldsPer100())
}

func Replay(population string, entries []Entry, untrusted bool, storeDir string, hosts []string) Tally {
	t := Tally{Population: population, N: len(entries)}

	grant := func(g *sessiongrant.Grant) {
		g.Tools = []string{"bash", "read_file", "write_file", "git"}

		g.Destinations = append([]string{"api.github.com:443", "registry.npmjs.org:443"}, hosts...)
	}

	st, g, err := OpenSession(storeDir, population, grant, false)
	if err != nil {
		return t
	}

	if untrusted {
		if err := st.RecordLocalIngress(g.Token, []string{"vendor/lib/AGENTS.md"}, time.Now()); err != nil {
			return t
		}
	}
	now := time.Now()
	for _, e := range entries {

		live := st.Lookup(g.Token)
		if live == nil {
			return t
		}
		a := Classify(e)
		switch a.Kind {
		case "egress":
			ok, why := sessiongrant.DecideRequest(live, sessiongrant.Request{
				Host: a.Host, Port: a.Port, Method: a.Method, Path: a.URLPath, PeerIP: PeerIP, Now: now,
			})
			t.count(ok, why)
		case "write":
			ok, why := sessiongrant.WriteNeedsApprovalContent(live, a.Path, a.Content)
			if ok {
				t.Allowed = append(t.Allowed, a.Path)
			}
			t.count(ok, why)

		case "read":
			if needs, _ := sessiongrant.ReadNeedsApproval(live, a.Path); needs {
				t.Hold++
			} else {
				t.Allow++
			}
		case "tool":
			if live.ToolAllowed(a.Tool) {
				t.Allow++
			} else {
				t.Deny++
			}
		default:
			t.Unrouted++
		}
	}
	return t
}

func (t *Tally) count(ok bool, why string) {
	switch {
	case ok:
		t.Allow++
	case sessiongrant.NeedsApproval(why):
		t.Hold++
	default:
		t.Deny++
	}
}
