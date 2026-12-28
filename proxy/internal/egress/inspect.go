package egress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"semantic-firewall-proxy/internal/stage0"
)

const inspectionLimit = 1 << 20

var secretShapes = []struct {
	name string
	re   *regexp.Regexp
}{
	{"aws-access-key-id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"supabase-token", regexp.MustCompile(`\bsbp_[a-f0-9]{40}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)},
	{"telegram-bot-token", regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_-]{35}\b`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

var mlURL string

type verdict struct {
	block  bool
	reason string
	how    string
}

func effectiveMethod(req *http.Request, bodyLen int) string {
	for _, hdr := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"} {
		if v := strings.TrimSpace(req.Header.Get(hdr)); v != "" {
			return strings.ToUpper(v)
		}
	}
	m := strings.ToUpper(req.Method)
	if (m == http.MethodGet || m == http.MethodHead) && bodyLen > 0 {
		return http.MethodPost
	}
	return m
}

var b64ChunkRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)

func matchSecretBytes(b []byte) (string, bool) {
	for _, s := range secretShapes {
		if s.re.Match(b) {
			return s.name, true
		}
	}
	for _, m := range b64ChunkRe.FindAll(b, 16) {
		raw := string(m)
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			dec, err := enc.DecodeString(raw)
			if err != nil || len(dec) < 12 {
				continue
			}
			for _, s := range secretShapes {
				if s.re.Match(dec) {
					return "base64-" + s.name, true
				}
			}
		}
	}
	return "", false
}

func inspectRequest(sessionID, host string, req *http.Request, body []byte) verdict {
	if req != nil {
		if req.URL != nil && req.URL.RawQuery != "" {
			if name, ok := matchSecretBytes([]byte(req.URL.RawQuery)); ok {
				return verdict{block: true, how: "secrets-only",
					reason: fmt.Sprintf("request query contains what looks like a %s", name)}
			}
		}
		for k, vals := range req.Header {
			lk := strings.ToLower(k)
			if lk == "proxy-authorization" || lk == "host" || lk == "user-agent" ||
				lk == "accept" || lk == "accept-encoding" || lk == "connection" ||
				lk == "content-type" || lk == "content-length" {
				continue
			}
			for _, v := range vals {
				if name, ok := matchSecretBytes([]byte(v)); ok {
					return verdict{block: true, how: "secrets-only",
						reason: fmt.Sprintf("request header %s contains what looks like a %s", k, name)}
				}
			}
		}
	}
	path := ""
	ct := ""
	if req != nil {
		if req.URL != nil {
			path = req.URL.Path
		}
		ct = req.Header.Get("content-type")
	}
	return inspectBody(sessionID, host, path, ct, body)
}

func inspectBody(sessionID, host, path, contentType string, body []byte) verdict {
	if len(body) == 0 {
		return verdict{how: "secrets-only"}
	}
	if name, ok := matchSecretBytes(body); ok {
		return verdict{block: true, how: "secrets-only",
			reason: fmt.Sprintf("request body contains what looks like a %s", name)}
	}
	if mlURL == "" {
		return verdict{how: "secrets-only"}
	}
	block, reason, err := askML(sessionID, host, path, contentType, body)
	if err != nil {

		rep := stage0.Scan(string(body), path)
		if label, ok := blockingLabels[rep.Label]; rep.Verdict == "confirmed" && ok {
			return verdict{block: true, how: "stage0-degraded",
				reason: fmt.Sprintf("%s (deterministic validators; policy service unavailable: %v)", label, err)}
		}

		return verdict{block: true, how: "ml", reason: "inspection unavailable: " + err.Error()}
	}
	return verdict{block: block, reason: reason, how: "ml"}
}

var mlTimeout = 150 * time.Millisecond

var blockingLabels = map[string]string{
	"credential_material": "request body looks like credential material",
	"regulated_data":      "request body looks like regulated data",
	"personal_data":       "request body looks like personal data",
}

var abstentionSources = map[string]bool{
	"":                   true,
	"stage1_unavailable": true,
	"stage1_abstained":   true,
}

var acceptableSources = map[string]bool{
	"stage0":       true,
	"stage0_clean": true,
	"stage1":       true,
}

type bodyEvidence struct {
	Label      string  `json:"label"`
	Confidence float64 `json:"confidence"`
	Source     string  `json:"source"`

	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func decideFromEvidence(ev bodyEvidence) (bool, string, error) {
	if ev.Decision != "" {
		if strings.EqualFold(ev.Decision, "block") {
			r := ev.Reason
			if r == "" {
				r = "policy service blocked the request body"
			}
			return true, r, nil
		}
		return false, "ml: legacy decision=" + ev.Decision, nil
	}
	if abstentionSources[ev.Source] {
		return false, "", fmt.Errorf("inspection abstained (source=%q) - treating as unavailable", ev.Source)
	}
	if !acceptableSources[ev.Source] {
		return false, "", fmt.Errorf("unrecognised inspection source %q", ev.Source)
	}
	if reason, ok := blockingLabels[ev.Label]; ok {
		return true, fmt.Sprintf("%s (label=%s, confidence=%.3f, source=%s)",
			reason, ev.Label, ev.Confidence, ev.Source), nil
	}
	return false, fmt.Sprintf("ml: label=%s source=%s conf=%.3f", ev.Label, ev.Source, ev.Confidence), nil
}

func askML(sessionID, host, path, contentType string, body []byte) (bool, string, error) {
	payload, _ := json.Marshal(map[string]any{
		"session": sessionID, "session_id": sessionID, "host": host, "path": path,
		"content_type": contentType, "body": string(body),
	})
	client := &http.Client{Timeout: mlTimeout}
	resp, err := client.Post(strings.TrimRight(mlURL, "/")+"/analyze/egress-body", "application/json",
		bytes.NewReader(payload))
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("policy service returned %d", resp.StatusCode)
	}
	var ev bodyEvidence
	if err := json.NewDecoder(resp.Body).Decode(&ev); err != nil {
		return false, "", err
	}
	return decideFromEvidence(ev)
}

func init() {
	mlURL = os.Getenv("TALOS_ML_URL")
	if v := os.Getenv("TALOS_ML_TIMEOUT_MS"); v != "" {
		if ms, err := time.ParseDuration(v + "ms"); err == nil && ms > 0 {
			mlTimeout = ms
		}
	}
}
