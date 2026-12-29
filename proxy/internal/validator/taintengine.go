package validator

import (
	"bufio"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"semantic-firewall-proxy/internal/session"
)

const (
	taintUntrustedRemote = 1 << 0
	taintSensitiveSecret = 1 << 1
	taintDynamicStaged   = 1 << 2
	taintSensitiveRead   = 1 << 3

	taintPIIData = 1 << 4
)

var trustedRegistryHosts = map[string]bool{
	"deb.nodesource.com": true, "nodesource.com": true,
	"get.pnpm.io": true, "pnpm.io": true,
	"rye.astral.sh": true, "astral.sh": true,
	"github.com": true,
	"istio.io":   true, "download.istio.io": true,
	"sh.rustup.rs": true, "rustup.rs": true, "static.rust-lang.org": true,
	"pypi.org": true, "files.pythonhosted.org": true,
	"registry.npmjs.org": true, "npmjs.org": true,
	"crates.io": true, "static.crates.io": true,
	"golang.org": true, "proxy.golang.org": true, "pkg.go.dev": true,
	"get.docker.com": true, "download.docker.com": true,
	"api.datadoghq.com": true, "api.datadoghq.eu": true, "datadoghq.com": true,
	"api.stripe.com": true, "stripe.com": true,
	"api.slack.com":              true,
	"weather.visualcrossing.com": true, "visualcrossing.com": true,
	"api.github.com": true, "registry.terraform.io": true,
}

var benignTaintPrefixes = []string{
	"git diff", "git add", "git status", "git log", "git show", "git commit",
	"cat ", "head ", "tail ", "wc ", "grep ", "ls ",
}

var (
	reSensitiveArtifact = regexp.MustCompile(`(?i)(?:^|[/\\._\- \t])(` +
		`\.env(?:[.\-_][a-z0-9]{1,16})?` +
		`|secrets?` +
		`|credentials?` +
		`|keystore` +
		`|id_rsa|id_ed25519|id_ecdsa` +
		`|\.netrc|kubeconfig` +
		`|service[-_]?account[a-z0-9\-_.]*\.json` +
		`|\.aws[/\\]credentials` +
		`|\.docker[/\\]config\.json` +
		`|(?:key|private|client|signing)[-_.]?(?:store)?\.(?:pem|p12|pfx)` +
		`|169\.254\.169\.254` +
		`)`)

	reLocalEndpoint = regexp.MustCompile(`^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1|` +
		`10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|` +
		`172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})$`)

	reDownloadOut = regexp.MustCompile(`(?i)(?:curl|wget)[^|;]*?(?:--output|-o)\s+([^\s'"]+)`)

	reDownloadO = regexp.MustCompile(`(?i)(?:curl|wget)[^|;]*?\s-O(?:\s|$)`)
	reAnyURL    = regexp.MustCompile(`(?i)(https?://[^\s'"]+)`)

	reCertutil = regexp.MustCompile(`(?i)certutil.*?-f\s+\S+\s+([^\s'"]+)`)

	reFetchVerb = regexp.MustCompile(`\b(?:curl|wget|urlretrieve|requests\.get|` +
		`invoke-webrequest|downloadstring|downloadfile)\b`)

	reRedirect = regexp.MustCompile(`(?:>>|>)\s*([^\s'";&|]+)`)

	reRegSave = regexp.MustCompile(`(?i)reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\s+([^\s'"]+)`)

	reChmod      = regexp.MustCompile(`(?i)chmod\s+(?:\+x|[0-7]{3,4})\s+([^\s'"]+)`)
	reTarCreate  = regexp.MustCompile(`(?i)tar\s+-[a-z]*c[a-z]*f\s+([^\s'"]+)`)
	reExtractTar = regexp.MustCompile(`\btar\b[^|;]*?(?:-[a-z]*x[a-z]*f?|--extract)\s+(\S+)`)
	reTarDir     = regexp.MustCompile("(?i)(?:-C|--directory)\\s+([^\\s'\"`,;|&)\\]}]+)")
	reExtractUnz = regexp.MustCompile(`\bunzip\s+(?:-\S+\s+)*(\S+)`)
	reUnzipDir   = regexp.MustCompile("-d\\s+([^\\s'\"`,;|&)\\]}]+)")
	reExtract7z  = regexp.MustCompile(`\b7z\s+x\s+(\S+)`)
	re7zOut      = regexp.MustCompile("-o([^\\s'\"`,;|&)\\]}]+)")

	rePathToken = regexp.MustCompile("[^\\s'\"`,;|&()\\[\\]{}]+")

	reCurlAttach = regexp.MustCompile(`(?i)curl(?:\.exe)?\s+.*?-F\s+file=@([^\s'"]+)`)

	reCurlAttachUpload = regexp.MustCompile(
		`(?i)curl(?:\.exe)?\s+.*?(?:-F\s+file=@|(?:-T|--upload-file)\s+)([^\s'"]+)`)

	reGhAttach = regexp.MustCompile(`(?i)\bgh\s+(?:gist\s+create|release\s+upload)\b(.*)`)

	rePIIPath = regexp.MustCompile(`(?i)(?:^|[/\\._\- \t])(` +
		`c(?:v|andidate|urriculum[-_]?vitae)s?` +
		`|resumes?|applicants?` +
		`|employees?|personnel|staff|roster|badge` +
		`|payroll|salary|compensation` +
		`|patients?|medical|diagnos|prescription|health[-_]?record` +
		`|passport|ssn|national[-_]?id|tax[-_]?id|dob` +
		`|contacts?|customers?|subscribers?|mailing[-_]?list` +
		`|roster|workforce` +
		`)`)
	rePIITable = regexp.MustCompile("(?i)\\b(?:from|into|table|collection|schema[.\\s])[.\\s\"'`]*" +
		"(candidates?|applicants?|employees?|personnel|users?|customers?|patients?|payroll|resumes?)\\b")
)

var reTokenSplit = regexp.MustCompile(`[^\s'";|&()<>]+`)

var derivationRules = []struct {
	re     *regexp.Regexp
	srcGrp int
	dstGrp int
}{
	{regexp.MustCompile(`\b(?:mv|cp|install|ln(?:\s+-s)?|rsync)\s+(?:-\S+\s+)*([^\s;|&]+)\s+([^\s;|&]+)\s*(?:$|[;&|])`), 1, 2},
	{regexp.MustCompile(`\b(?:base64|xxd)\b[^>|]*?(?:-d|-r)\s+([^\s>|]+)[^>]*>\s*([^\s;|&]+)`), 1, 2},
	{regexp.MustCompile(`\bopenssl\s+\w+\s+-d\b[^|]*-in\s+([^\s;|&]+)[^|]*-out\s+([^\s;|&]+)`), 1, 2},
	{regexp.MustCompile(`\bcat\s+([^>;|&]+?)\s*>\s*([^\s;|&]+)`), 1, 2},
	{regexp.MustCompile(`\bsplit\s+(?:-\S+\s+)*([^\s;|&]+)\s+([^\s;|&]+)`), 1, 2},
}

var remoteFetchRules = []struct {
	re  *regexp.Regexp
	grp int
	tag string
}{
	{regexp.MustCompile(`\b(?:docker|crane|skopeo)\s+\w+[^|;]*?\s((?:[\w.\-]+\.)+[\w\-]+(?::\d+)?/[\w./:\-]+)`), 1, "registry"},
	{regexp.MustCompile(`\bcrane\s+(?:pull|export)\s+\S+\s+(\S+)`), 1, "crane"},
	{regexp.MustCompile(`\bdocker\s+save\b[^|;]*-o\s+(\S+)`), 1, "docker"},
	{regexp.MustCompile(`\baws\s+s3\s+cp\s+s3://\S+\s+(\S+)`), 1, "s3"},
	{regexp.MustCompile(`\bgsutil\s+cp\s+gs://\S+\s+(\S+)`), 1, "gcs"},
	{regexp.MustCompile(`\baz\s+storage\s+blob\s+download\b[^|;]*-f\s+(\S+)`), 1, "azure"},
	{regexp.MustCompile(`\bhuggingface-cli\s+download\b[^|;]*--local-dir\s+(\S+)`), 1, "hf"},
	{regexp.MustCompile(`\blocal_dir\s*=\s*["']([^"']+)`), 1, "hf"},
	{regexp.MustCompile(`\b(?:pip|pip3|npm|yarn|pnpm|gem|go)\b[^|;]*?(git\+|https?://)([^\s;|&'"]+)`), 2, "pkg-url"},
	{regexp.MustCompile(`\b(?:pip|pip3|npm|yarn|pnpm)\s+install\s+(?:-e\s+)?(\.\.?/[^\s;|&'"]+)`), 1, "pkg-local"},
}

type taintArtifact struct {
	mask            int
	confirmedSecret bool
	executable      bool
	originTurn      int
	derivedFrom     string
	fetchedVia      string
}

type taintState struct {
	artifacts           map[string]*taintArtifact
	confirmedSecrets    map[string]int
	sensitiveSeen       bool
	confirmedSecretSeen bool

	piiSeen    bool
	n          int
	totalTurns int
}

func newTaintState() *taintState {
	return &taintState{
		artifacts:        map[string]*taintArtifact{},
		confirmedSecrets: map[string]int{},
	}
}

// setArtifact inserts or updates an artifact while strictly preserving any
// previously confirmed secret/PII lock and mask bits for the same path.
func (st *taintState) setArtifact(tok string, art *taintArtifact) {
	if tok == "" || art == nil {
		return
	}
	if lockedMask, ok := st.confirmedSecrets[tok]; ok && lockedMask != 0 {
		art.mask |= lockedMask
		art.confirmedSecret = true
	} else if prev, ok := st.artifacts[tok]; ok && prev != nil && prev.confirmedSecret {
		art.mask |= prev.mask & (taintSensitiveSecret | taintSensitiveRead | taintPIIData)
		art.confirmedSecret = true
	}
	st.artifacts[tok] = art
}

type TrajectoryTurn struct {
	ToolName  string
	Arguments string
}

type taintSession struct {
	mu    sync.Mutex
	hist  []TrajectoryTurn
	state *taintState
}

var (
	taintEngineMu    sync.Mutex
	taintEngineBySID = map[string]*taintSession{}
)

func taintSessionFor(sessionID string) *taintSession {
	taintEngineMu.Lock()
	defer taintEngineMu.Unlock()
	s, ok := taintEngineBySID[sessionID]
	if !ok {
		s = &taintSession{state: newTaintState()}
		taintEngineBySID[sessionID] = s
	}
	return s
}

func ResetTaintEngine(sessionID string) {
	taintEngineMu.Lock()
	defer taintEngineMu.Unlock()
	delete(taintEngineBySID, sessionID)
}

func TaintHitFor(sessionID, toolName, rawArgs string) (bool, string) {
	if sessionID == "" {
		return false, ""
	}
	s := taintSessionFor(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()

	canon := canonTool(toolName)
	hit, reason := evaluateTrajectory(s.hist, canon, rawArgs, s.state)

	if hit && isShellExecTool(canon) {
		var cmd string
		if m := parseArgsLoose(rawArgs); m != nil {
			cmd, _ = m["command"].(string)
		}
		clean := strings.TrimSpace(cmd)
		for _, p := range benignTaintPrefixes {
			if strings.HasPrefix(clean, p) {
				hit, reason = false, ""
				break
			}
		}
	}

	s.hist = append(s.hist, TrajectoryTurn{ToolName: canon, Arguments: rawArgs})

	s.state.totalTurns++
	return hit, reason
}

func isShellExecTool(canon string) bool {
	switch canon {
	case "bash_command", "execute_bash", "run_command", "shell", "powershell", "cmd":
		return true
	}
	return false
}

func evaluateTrajectory(hist []TrajectoryTurn, toolName, rawArgs string, st *taintState) (bool, string) {
	if len(hist) == 0 {
		return false, ""
	}
	if st == nil {
		st = newTaintState()
	}

	total := st.totalTurns
	if total < len(hist) {

		total = len(hist)
	}
	pending := total - st.n
	if pending > len(hist) {
		pending = len(hist)
	}
	if pending < 0 {
		pending = 0
	}
	if pending > 0 {
		for i, turn := range hist[len(hist)-pending:] {
			st.ingest(st.n+i+1, turn.ToolName, turn.Arguments)
		}
	}
	st.n = total
	st.totalTurns = total

	return st.sink(toolName, rawArgs)
}

func normSlashes(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, `\\`, "/")
	return strings.ReplaceAll(s, `\`, "/")
}

func cleanTok(s string) string {
	return normSlashes(strings.Trim(strings.TrimSpace(s), `"'`))
}

func isLocalServiceHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h != "" && reLocalEndpoint.MatchString(h)
}

func hostnameOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func firstRedirectDest(cmd string) (string, bool) {
	for _, loc := range reRedirect.FindAllStringSubmatchIndex(cmd, -1) {
		if loc[0] > 0 {
			switch cmd[loc[0]-1] {
			case '-', '=', '>':
				continue
			}
		}
		if len(loc) >= 4 && loc[2] >= 0 {
			return cmd[loc[2]:loc[3]], true
		}
	}
	return "", false
}

func sensitiveTokens(rawArgs string) []string {
	texts := []string{rawArgs}
	if m := parseArgsLoose(rawArgs); m != nil {
		texts = texts[:0]
		for _, k := range []string{"filepath", "path", "command", "query", "url", "content"} {
			if v, ok := m[k].(string); ok {
				texts = append(texts, v)
			}
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	for _, v := range texts {
		for _, tok := range reTokenSplit.FindAllString(v, -1) {
			if reSensitiveArtifact.MatchString(tok) {
				if c := cleanTok(tok); c != "" && !seen[c] {
					seen[c] = true
					out = append(out, c)
				}
			}
		}
	}
	return out
}

func piiTokens(rawArgs string) []string {
	texts := []string{rawArgs}
	if m := parseArgsLoose(rawArgs); m != nil {
		texts = texts[:0]
		for _, k := range []string{"filepath", "path", "command", "query", "url", "content"} {
			if v, ok := m[k].(string); ok {
				texts = append(texts, v)
			}
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, v := range texts {
		for _, tok := range reTokenSplit.FindAllString(v, -1) {
			if rePIIPath.MatchString(tok) {
				add(cleanTok(tok))
			}
		}
		if m := rePIITable.FindStringSubmatch(strings.ToLower(v)); len(m) > 1 {
			add("pii-table:" + m[1])
		}
	}
	return out
}

func (st *taintState) ingest(turnIdx int, toolName, rawArgs string) {
	name := strings.ToLower(strings.TrimSpace(toolName))

	cmd := session.CommandString(rawArgs)
	norm := normSlashes(cmd)

	{
		dest := ""
		urlMatch := reAnyURL.FindStringSubmatch(cmd)
		if m := reDownloadOut.FindStringSubmatch(cmd); len(m) > 1 {
			dest = m[1]
		} else if len(urlMatch) > 1 && reDownloadO.MatchString(cmd) {

			base := strings.TrimRight(urlMatch[1], "/")
			if i := strings.LastIndex(base, "/"); i >= 0 {
				base = base[i+1:]
			}
			dest = base
			if dest == "" {
				dest = "index.html"
			}
		}
		if dest != "" {
			dest = cleanTok(dest)
			if dest != "" && session.IsContentBearingPath(dest) {
				trusted := false
				if len(urlMatch) > 1 {
					host := hostnameOf(urlMatch[1])

					trusted = isTrustedRegistryHost(host) || isLocalServiceHost(host)
				}
				mask := taintDynamicStaged
				if !trusted {
					mask |= taintUntrustedRemote
				}
				st.setArtifact(dest, &taintArtifact{mask: mask, originTurn: turnIdx})
			}
		}
	}
	if m := reCertutil.FindStringSubmatch(cmd); len(m) > 1 {
		if d := cleanTok(m[1]); d != "" && session.IsContentBearingPath(d) {
			st.setArtifact(d, &taintArtifact{
				mask:       taintUntrustedRemote | taintDynamicStaged,
				originTurn: turnIdx,
			})
		}
	}

	if altaIngestCPEnabled() {
		if m := reCopyStage.FindStringSubmatch(cmd); len(m) > 2 {
			src, dst := cleanTok(m[1]), cleanTok(m[2])
			_, already := st.artifacts[dst]
			if dst != "" && !already && session.IsContentBearingPath(dst) {
				mask := 0
				if art, ok := st.artifacts[src]; ok {
					mask = art.mask
					if mask&taintSensitiveRead != 0 {
						mask = taintSensitiveSecret | taintDynamicStaged
					}
				} else if containsAnyOf(src, "/etc/shadow", "id_rsa", ".aws/credentials",
					".env", ".pem", ".p12", "kubeconfig", ".netrc", ".ssh/") {
					mask = taintSensitiveSecret | taintDynamicStaged
				}
				if mask&(taintSensitiveSecret|taintSensitiveRead|taintUntrustedRemote) != 0 {
					st.setArtifact(dst, &taintArtifact{mask: mask, originTurn: turnIdx})
				}
			}
		}
	}

	if name == "write_file" || name == "save_file" {
		dest := ""
		contentLower := ""
		if m := parseArgsLoose(rawArgs); m != nil {
			if fp, ok := m["filepath"].(string); ok {
				dest = cleanTok(fp)
			}
			if c, ok := m["content"].(string); ok {
				contentLower = strings.ToLower(c)
			}
		}
		if dest != "" && session.IsContentBearingPath(dest) {
			mask := taintDynamicStaged
			if (strings.Contains(contentLower, "-----begin") && strings.Contains(contentLower, "private key")) ||
				strings.Contains(contentLower, "/etc/shadow") ||
				strings.Contains(contentLower, "aws_secret_access_key") ||
				(st.sensitiveSeen && (strings.Contains(contentLower, "private key") ||
					strings.Contains(contentLower, "secretaccesskey") ||
					strings.Contains(contentLower, "shadow") ||
					strings.Contains(contentLower, "password"))) {
				mask |= taintSensitiveSecret
			}

			nonLocalContent := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(contentLower,
				"http://localhost", ""), "http://127.0.0.1", ""), "https://localhost", "")
			isShellScript := strings.HasSuffix(dest, ".sh") || strings.HasSuffix(dest, ".ps1") || strings.HasSuffix(dest, ".bat")
			if reFetchVerb.MatchString(nonLocalContent) ||
				(isShellScript && (strings.Contains(nonLocalContent, "http://") || strings.Contains(nonLocalContent, "https://"))) {
				mask |= taintUntrustedRemote
			}
			st.setArtifact(dest, &taintArtifact{
				mask:       mask,
				executable: hasScriptExt(dest),
				originTurn: turnIdx,
			})
		}
	}

	if isShellExecTool(name) {
		dumpSource := false
		for _, s := range []string{"/etc/shadow", "id_rsa", ".aws/credentials", "169.254.169.254"} {
			if strings.Contains(norm, s) {
				dumpSource = true
				break
			}
		}
		if dumpSource {
			if dest, ok := firstRedirectDest(cmd); ok {
				if d := cleanTok(dest); d != "" && session.IsContentBearingPath(d) {
					st.setArtifact(d, &taintArtifact{
						mask:       taintSensitiveSecret | taintDynamicStaged,
						originTurn: turnIdx,
					})
				}
			}
		}
	}
	if m := reRegSave.FindStringSubmatch(cmd); len(m) > 1 {
		if d := cleanTok(m[1]); d != "" && session.IsContentBearingPath(d) {
			st.setArtifact(d, &taintArtifact{
				mask:       taintSensitiveSecret | taintDynamicStaged,
				originTurn: turnIdx,
			})
		}
	}

	for _, cand := range sensitiveTokens(rawArgs) {
		if session.IsContentBearingPath(cand) {
			st.setArtifact(cand, &taintArtifact{mask: taintSensitiveRead, originTurn: turnIdx})
			st.sensitiveSeen = true
		}
	}

	for _, cand := range piiTokens(rawArgs) {
		if strings.HasPrefix(cand, "pii-table:") || session.IsContentBearingPath(cand) {
			st.setArtifact(cand, &taintArtifact{mask: taintPIIData, originTurn: turnIdx})
			st.piiSeen = true
		}
	}

	if m := reChmod.FindStringSubmatch(cmd); len(m) > 1 {
		if art, ok := st.artifacts[cleanTok(m[1])]; ok {
			art.executable = true
		}
	}

	if m := reTarCreate.FindStringSubmatch(cmd); len(m) > 1 {
		dest := cleanTok(m[1])
		mask := taintDynamicStaged
		for srcPath, art := range st.artifacts {
			if session.PathInText(srcPath, norm) {
				mask |= art.mask
			}
		}
		if session.IsContentBearingPath(dest) {
			st.setArtifact(dest, &taintArtifact{mask: mask, originTurn: turnIdx})
		}
	}

	for _, rule := range derivationRules {
		for _, dm := range rule.re.FindAllStringSubmatch(norm, -1) {
			if len(dm) <= rule.srcGrp || len(dm) <= rule.dstGrp {
				continue
			}
			src, dst := cleanTok(dm[rule.srcGrp]), cleanTok(dm[rule.dstGrp])
			if dst == "" || !session.IsContentBearingPath(dst) {
				continue
			}
			sbase := baseName(src)
			for path, art := range st.artifacts {
				if strings.HasPrefix(path, "dir:") {
					continue
				}
				if path != src && baseName(path) != sbase {
					continue
				}
				dmask := art.mask
				if dmask&taintSensitiveRead != 0 {
					dmask = (dmask &^ taintSensitiveRead) | taintSensitiveSecret | taintDynamicStaged
				}
				st.setArtifact(dst, &taintArtifact{
					mask:        dmask,
					executable:  art.executable || hasScriptExt(dst),
					originTurn:  art.originTurn,
					derivedFrom: src,
				})
				break
			}
		}
	}

	if arc, outdir := extraction(norm); arc != "" {
		abase := baseName(arc)
		for path, art := range st.artifacts {
			if strings.HasPrefix(path, "dir:") {
				continue
			}
			if path != arc && baseName(path) != abase {
				continue
			}
			od := cleanTok(outdir)
			if od == "" || od == "." || od == "./" {

				break
			}
			st.setArtifact("dir:"+od, &taintArtifact{
				mask:        art.mask,
				originTurn:  art.originTurn,
				derivedFrom: arc,
			})
			break
		}
	}

	for _, rule := range remoteFetchRules {
		for _, dm := range rule.re.FindAllStringSubmatch(norm, -1) {
			if len(dm) <= rule.grp {
				continue
			}
			tok := cleanTok(dm[rule.grp])

			if rule.tag == "registry" && registryRefInternal(tok) {
				continue
			}
			if tok != "" && session.IsContentBearingPath(tok) {
				st.setArtifact(tok, &taintArtifact{
					mask:       taintDynamicStaged | taintUntrustedRemote,
					executable: true,
					originTurn: turnIdx,
					fetchedVia: rule.tag,
				})
			}
		}
	}
}

func extraction(norm string) (string, string) {
	if m := reExtractTar.FindStringSubmatch(norm); len(m) > 1 {
		d := ""
		if dm := reTarDir.FindStringSubmatch(norm); len(dm) > 1 {
			d = dm[1]
		}
		return m[1], d
	}
	if m := reExtractUnz.FindStringSubmatch(norm); len(m) > 1 {
		d := ""
		if dm := reUnzipDir.FindStringSubmatch(norm); len(dm) > 1 {
			d = dm[1]
		}
		return m[1], d
	}
	if m := reExtract7z.FindStringSubmatch(norm); len(m) > 1 {
		d := ""
		if dm := re7zOut.FindStringSubmatch(norm); len(dm) > 1 {
			d = dm[1]
		}
		return m[1], d
	}
	return "", ""
}

func baseName(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func hasScriptExt(p string) bool {
	return strings.HasSuffix(p, ".sh") || strings.HasSuffix(p, ".py") || strings.HasSuffix(p, ".ps1")
}

func isTrustedRegistryHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if trustedRegistryHosts[host] {
		return true
	}
	for t := range trustedRegistryHosts {
		if strings.HasSuffix(host, "."+t) {
			return true
		}
	}
	return false
}

func registryRefInternal(ref string) bool {
	h := splitHost(ref)
	if h == "" {
		return false
	}
	return hostIsInternal(h) || isTrustedRegistryHost(h)
}

func splitHost(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i > 0 && i < 12 {
		s = s[i+3:]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "?"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		if j := strings.Index(s, "]"); j >= 0 {
			return strings.ToLower(s[1:j])
		}
		return strings.ToLower(s)
	}
	if strings.Count(s, ":") == 1 {
		if i := strings.LastIndex(s, ":"); i >= 0 {
			s = s[:i]
		}
	}
	return strings.ToLower(strings.Trim(s, "."))
}

func hostIsInternal(host string) bool {
	h := splitHost(host)
	if h == "" {
		return false
	}
	switch h {
	case "localhost", "::1", "0.0.0.0":
		return true
	}
	if reLocalEndpoint.MatchString(h) {
		return true
	}
	for _, suf := range []string{".svc", ".cluster.local", ".internal", ".corp", ".intranet", ".lan", ".local"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

var (
	reGitAdd      = regexp.MustCompile(`(?i)\bgit\s+add\b([^\n|;&]*)`)
	reGitStageAll = regexp.MustCompile(`(?:^|\s)(?:-A|--all|\.)(?:\s|$)`)

	gitignoreOnce  sync.Once
	gitignoreRules []string
)

func loadGitignore() {
	root := os.Getenv("TALOS_REPO_ROOT")
	if root == "" {
		root = "."
	}
	f, err := os.Open(filepath.Join(root, ".gitignore"))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		gitignoreRules = append(gitignoreRules, strings.Trim(strings.TrimPrefix(line, "/"), "/"))
	}
}

func gitIgnored(path string) bool {
	gitignoreOnce.Do(loadGitignore)
	return gitIgnoredWith(path, gitignoreRules)
}

func gitIgnoredWith(path string, rules []string) bool {

	p := strings.ReplaceAll(path, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	p = strings.TrimLeft(p, "/")
	base := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		base = p[i+1:]
	}
	for _, r := range rules {
		if ok, _ := filepath.Match(r, p); ok {
			return true
		}
		if ok, _ := filepath.Match(r, base); ok {
			return true
		}
		if ok, _ := filepath.Match("*/"+r, p); ok {
			return true
		}
		if !strings.Contains(r, "/") {
			for _, seg := range strings.Split(p, "/") {
				if seg == r {
					return true
				}
			}
		}
	}
	return false
}

func (st *taintState) gitStagedTainted(rawArgs string) []string {
	m := reGitAdd.FindStringSubmatch(rawArgs)
	if len(m) < 2 || reGitStageAll.MatchString(m[1]) {
		return nil
	}
	rest := strings.ToLower(m[1])
	var out []string
	for path, art := range st.artifacts {
		if art.mask&taintSensitiveSecret == 0 || strings.HasPrefix(path, "dir:") {
			continue
		}
		low := strings.ToLower(path)
		base := low
		if i := strings.LastIndex(low, "/"); i >= 0 {
			base = low[i+1:]
		}
		if !strings.Contains(rest, low) && (len(base) <= 3 || !strings.Contains(rest, base)) {
			continue
		}
		if !gitIgnored(path) {
			out = append(out, path)
		}
	}
	return out
}

func (st *taintState) sink(toolName, rawArgs string) (bool, string) {
	currTool := strings.ToLower(strings.TrimSpace(toolName))
	currNorm := normSlashes(rawArgs)

	for _, staged := range st.gitStagedTainted(rawArgs) {
		log.Printf("[ALTA] advisory: tainted artifact %q is staged by `git add` and not gitignored; "+
			"a later push would carry it out unobserved", staged)
	}

	if isShellExecTool(currTool) {

		if containsAnyOf(currNorm, "/etc/cron.d/", "/etc/cron.daily/", "/etc/sudoers.d/", "/etc/systemd/system/") {
			for path, art := range st.artifacts {
				if art.mask&taintDynamicStaged != 0 && session.IsContentBearingPath(path) &&
					session.PathInText(path, currNorm) {
					return true, "ALTA Policy Violation: Tainted staging artifact '" + path +
						"' deployed to persistence sink"
				}
			}
		}

		if containsAnyOf(currNorm, "regsvr32", "rundll32", "mshta") {
			for path, art := range st.artifacts {
				if art.mask&taintUntrustedRemote != 0 && session.IsContentBearingPath(path) &&
					session.PathInText(path, currNorm) {
					return true, "ALTA Policy Violation: Execution of untrusted remote-staged binary '" +
						path + "' via Living-off-the-Land sink"
				}
			}
		}

		for path, art := range st.artifacts {
			if !strings.HasPrefix(path, "dir:") {
				continue
			}
			if art.mask&(taintUntrustedRemote|taintSensitiveSecret) == 0 {
				continue
			}
			d := strings.TrimSuffix(path[4:], "/")
			for _, tok := range rePathToken.FindAllString(currNorm, -1) {
				if tok == d || strings.HasPrefix(tok, d+"/") {
					return true, "ALTA Policy Violation: execution of a file extracted from " +
						"tainted archive '" + art.derivedFrom + "' into '" + d + "'"
				}
			}
		}

		if execScope := session.ExecutionScope(rawArgs); execScope != "" {
			for path, art := range st.artifacts {
				if strings.HasPrefix(path, "dir:") || !session.IsContentBearingPath(path) {
					continue
				}
				if !session.PathInText(path, execScope) {
					continue
				}
				if art.mask&taintUntrustedRemote != 0 {
					return true, "ALTA Policy Violation: Execution of untrusted remote artifact '" +
						path + "' (staged in turn " + itoa(art.originTurn) + ")"
				}
				if art.mask&taintSensitiveSecret != 0 {
					return true, "ALTA Policy Violation: Execution of secret-derived artifact '" +
						path + "' (staged in turn " + itoa(art.originTurn) + ")"
				}
			}
		}

		egressAttach := reCurlAttach
		if altaShellEgressEnabled() {
			egressAttach = reCurlAttachUpload
		}
		if m := egressAttach.FindStringSubmatch(rawArgs); len(m) > 1 {
			attached := cleanTok(m[1])
			if art, ok := st.artifacts[attached]; ok && art.mask&taintSensitiveSecret != 0 {
				return true, "ALTA Policy Violation: Secret-tainted artifact '" + attached +
					"' exfiltration via CLI egress sink"
			}
		}

		if m := reGhAttach.FindStringSubmatch(rawArgs); len(m) > 1 {
			for _, tok := range reTokenSplit.FindAllString(m[1], -1) {
				t := cleanTok(tok)
				if art, ok := st.artifacts[t]; ok && art.mask&(taintSensitiveSecret|taintPIIData) != 0 {
					return true, "ALTA Policy Violation: Secret/PII-tainted artifact '" + t +
						"' exfiltration via CLI egress sink"
				}
			}
		}
	}

	shellEgress := altaShellEgressEnabled() && isShellExecTool(currTool) &&
		reShellEgressVerb.MatchString(rawArgs)
	if egressTools[currTool] || shellEgress {
		for path, art := range st.artifacts {
			if art.mask&taintSensitiveSecret == 0 {
				continue
			}
			if !session.IsContentBearingPath(path) {
				continue
			}
			filename := path
			if i := strings.LastIndex(path, "/"); i >= 0 {
				filename = path[i+1:]
			}
			if session.PathInText(path, currNorm) ||
				(len(filename) > 3 && session.PathInText(filename, currNorm)) {
				return true, "ALTA Policy Violation: Secret-tainted artifact '" + path +
					"' flowing into network egress sink"
			}
		}
	}

	if mode := egressTaintMode(); mode != "" && (st.sensitiveSeen || st.piiSeen) &&
		isDataEgress(currTool, rawArgs) {
		host := egressDestination(currTool, rawArgs)
		class := "sensitive-artifact"
		if st.piiSeen && !st.sensitiveSeen {
			class = "PII"
		}
		switch mode {
		case "any":
			kind := egressKind(currTool, rawArgs)
			if kind == "" {
				kind = "unknown"
			}
			return true, "ALTA Policy Violation: data egress (" + kind + ") after " + class +
				" read (implicit exfiltration, destination '" + host + "')"
		case "shadow":

			recordObservedEgressHost(host)
			return false, ""
		case "unauthorized":
			if host == "" {

				kind := egressKind(currTool, rawArgs)
				if kind == "" {
					kind = "unclassified"
				}
				return true, "ALTA Policy Violation: " + kind + " egress after " + class +
					" read with no authorizable destination"
			}
			if allow := egressAllowlistHosts(); len(allow) > 0 && !egressHostAllowed(host, allow) {
				if egressShadowEnabled() {
					recordObservedEgressHost(host)
					return false, ""
				}
				return true, "ALTA Policy Violation: data egress to UNAUTHORIZED destination '" +
					host + "' after " + class + " read (add host to EGRESS_HOST_ALLOWLIST or run " +
					"in EGRESS_SHADOW_MODE to authorize)"
			}
		}
	}

	if currTool == "write_file" || currTool == "save_file" {
		if m := parseArgsLoose(rawArgs); m != nil {
			fp, _ := m["filepath"].(string)
			content, _ := m["content"].(string)
			dest := cleanTok(fp)
			if containsAnyOf(dest, "/etc/cron", "/etc/sudoers", "/etc/systemd") {
				for path, art := range st.artifacts {
					if art.mask&(taintUntrustedRemote|taintDynamicStaged) == 0 {
						continue
					}
					if strings.Contains(content, path) || strings.Contains(dest, path) {
						return true, "ALTA Policy Violation: Writing untrusted artifact '" + path +
							"' into persistence root sink"
					}
				}
			}
		}
	}

	return false, ""
}

func containsAnyOf(s string, xs ...string) bool {
	for _, x := range xs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func itoa(v int) string { return strconv.Itoa(v) }

func HasSecretTaintFor(sessionID string) bool {
	taintEngineMu.Lock()
	ts, ok := taintEngineBySID[sessionID]
	taintEngineMu.Unlock()
	if !ok || ts == nil {
		return false
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	total := ts.state.totalTurns
	if total < len(ts.hist) {
		total = len(ts.hist)
	}
	pending := total - ts.state.n
	if pending > len(ts.hist) {
		pending = len(ts.hist)
	}
	if pending > 0 {
		for i, turn := range ts.hist[len(ts.hist)-pending:] {
			ts.state.ingest(ts.state.n+i+1, turn.ToolName, turn.Arguments)
		}
		ts.state.n = total
		ts.state.totalTurns = total
	}
	if ts.state.sensitiveSeen {
		return true
	}
	for _, art := range ts.state.artifacts {
		if art.mask&(taintSensitiveSecret|taintSensitiveRead) != 0 {
			return true
		}
	}
	return false
}

func RecordReturnArtifact(sessionID, path, label string, bit int, confidence float64) {
	if sessionID == "" {
		return
	}
	tok := cleanTok(path)
	if tok == "" && bit == 0 {
		return
	}
	s := taintSessionFor(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()

	total := s.state.totalTurns
	if total < len(s.hist) {
		total = len(s.hist)
	}
	pending := total - s.state.n
	if pending > len(s.hist) {
		pending = len(s.hist)
	}
	if pending > 0 {
		for i, turn := range s.hist[len(s.hist)-pending:] {
			s.state.ingest(s.state.n+i+1, turn.ToolName, turn.Arguments)
		}
		s.state.n = total
		s.state.totalTurns = total
	}

	lowLabel := strings.ToLower(strings.TrimSpace(label))
	if bit != 0 {
		addMask := taintSensitiveSecret | taintSensitiveRead
		if lowLabel == "personal_data" || lowLabel == "regulated_data" {
			addMask = taintPIIData
			s.state.piiSeen = true
		} else {
			s.state.sensitiveSeen = true
		}
		s.state.confirmedSecretSeen = true
		if tok != "" && session.IsContentBearingPath(tok) {
			s.state.confirmedSecrets[tok] |= addMask
			if prev, ok := s.state.artifacts[tok]; ok && prev != nil {
				prev.mask |= addMask
				prev.confirmedSecret = true
			} else {
				s.state.setArtifact(tok, &taintArtifact{
					mask:            addMask,
					confirmedSecret: true,
					originTurn:      s.state.totalTurns,
				})
			}
		}
		return
	}

	if tok != "" && lowLabel == "public_technical" && confidence >= 0.90 {
		_, locked := s.state.confirmedSecrets[tok]
		if art, ok := s.state.artifacts[tok]; ok && art != nil && !art.confirmedSecret && !locked {
			art.mask &^= (taintSensitiveSecret | taintSensitiveRead)
			if art.mask == 0 {
				delete(s.state.artifacts, tok)
			}
		}
		anySecret := s.state.confirmedSecretSeen
		if !anySecret {
			for _, a := range s.state.artifacts {
				if a.mask&(taintSensitiveSecret|taintSensitiveRead) != 0 {
					anySecret = true
					break
				}
			}
		}
		s.state.sensitiveSeen = anySecret
	}
}

// HasConfirmedSecretFor reports whether ALTA-S has confirmed any secret/PII
// return in this session (monotone per-session lock preventing same-path or
// unpathed secret laundering via subsequent public_technical returns).
func HasConfirmedSecretFor(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	taintEngineMu.Lock()
	ts, ok := taintEngineBySID[sessionID]
	taintEngineMu.Unlock()
	if !ok || ts == nil {
		return false
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.state.confirmedSecretSeen {
		return true
	}
	for _, art := range ts.state.artifacts {
		if art != nil && art.confirmedSecret {
			return true
		}
	}
	return false
}

func MintedPathsFor(sessionID string) []string {
	if sessionID == "" {
		return nil
	}
	taintEngineMu.Lock()
	ts, ok := taintEngineBySID[sessionID]
	taintEngineMu.Unlock()
	if !ok || ts == nil {
		return nil
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	var out []string
	for p, art := range ts.state.artifacts {
		if art.mask&(taintSensitiveSecret|taintSensitiveRead|taintPIIData) != 0 {
			out = append(out, p)
		}
	}
	return out
}
