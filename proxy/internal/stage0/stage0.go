package stage0

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

//go:embed patterns.json
var embeddedPatterns []byte

const (
	HighConfidence = 0.95

	MidConfidence = 0.80

	ContextWindow = 80

	MinEntropyLen = 20

	MaxScanChars = 32000
)

type Hit struct {
	PatternID  string
	Family     string
	Confidence float64
	Start      int
	End        int
	Length     int
	Prefix4    string
	Digest     string
}

type Candidate struct {
	Start    int
	End      int
	Length   int
	Entropy  float64
	Alphabet int
	Prefix4  string
	Digest   string
}

type ValueHit struct {
	Kind   string
	Start  int
	End    int
	Length int
	Digest string
}

type Report struct {
	Label        string
	Verdict      string
	Confidence   float64
	Hits         []Hit
	Values       []ValueHit
	ExcludedPath bool
}

type patternDef struct {
	ID         string  `json:"id"`
	Family     string  `json:"family"`
	Confidence float64 `json:"confidence"`
	Regex      string  `json:"regex"`
}

type patternFile struct {
	PrefixPatterns     []patternDef `json:"prefix_patterns"`
	PlaceholderMarkers []string     `json:"placeholder_markers"`
	PlaceholderExact   []string     `json:"placeholder_exact"`
	ContextKeywords    []string     `json:"context_keywords"`
	ExcludedFields     []string     `json:"entropy_excluded_field_names"`
	ExcludedSuffixes   []string     `json:"entropy_excluded_path_suffixes"`
}

type compiledPattern struct {
	id         string
	family     string
	confidence float64
	rx         *regexp.Regexp
}

var (
	compiledPatterns   []compiledPattern
	placeholderMarkers []string
	placeholderExact   []string
	contextKeywords    []string
	excludedFields     []string
	excludedSuffixes   []string

	jwtRE     = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{0,}`)
	entropyRE = regexp.MustCompile(`[A-Za-z0-9+/_\-]{20,}={0,2}`)
	hexOnlyRE = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	cardRE    = regexp.MustCompile(`(?:\d[ -]?){12,18}\d`)
	ibanRE    = regexp.MustCompile(`[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?`)
	pemEndRE  = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemBodyRE = regexp.MustCompile(`^\s*[A-Za-z0-9+/=][A-Za-z0-9+/=\s]{63,}`)
)

func init() {
	var pf patternFile
	if err := json.Unmarshal(embeddedPatterns, &pf); err != nil {
		panic(fmt.Sprintf("stage0: embedded patterns are invalid: %v", err))
	}
	for _, p := range pf.PrefixPatterns {
		rx, err := regexp.Compile(p.Regex)
		if err != nil {
			panic(fmt.Sprintf("stage0: pattern %s does not compile under RE2: %v", p.ID, err))
		}
		compiledPatterns = append(compiledPatterns, compiledPattern{p.ID, p.Family, p.Confidence, rx})
	}
	for _, m := range pf.PlaceholderMarkers {
		placeholderMarkers = append(placeholderMarkers, strings.ToLower(m))
	}
	for _, m := range pf.PlaceholderExact {
		placeholderExact = append(placeholderExact, strings.ToLower(m))
	}
	for _, k := range pf.ContextKeywords {
		contextKeywords = append(contextKeywords, strings.ToLower(k))
	}
	for _, f := range pf.ExcludedFields {
		excludedFields = append(excludedFields, strings.ToLower(f))
	}
	for _, s := range pf.ExcludedSuffixes {
		excludedSuffixes = append(excludedSuffixes, strings.ToLower(s))
	}
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}

func IsPlaceholder(value string) bool {
	low := strings.ToLower(strings.TrimSpace(value))
	for _, e := range placeholderExact {
		if low == e {
			return true
		}
	}
	for _, m := range placeholderMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func hasSecretContext(text string, start, end int) bool {
	lo := start - ContextWindow
	if lo < 0 {
		lo = 0
	}
	hi := end + ContextWindow
	if hi > len(text) {
		hi = len(text)
	}
	ctx := strings.ToLower(text[lo:hi])
	for _, kw := range contextKeywords {
		if strings.Contains(ctx, kw) {
			return true
		}
	}
	return false
}

func pathIsEntropyExcluded(path string) bool {
	if path == "" {
		return false
	}
	low := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.Contains(low, "node_modules/") {
		return true
	}
	for _, suffix := range excludedSuffixes {
		if strings.HasSuffix(low, suffix) {
			return true
		}
	}
	return false
}

func LuhnOK(candidate string) bool {
	var ds []int
	for _, r := range candidate {
		if r >= '0' && r <= '9' {
			ds = append(ds, int(r-'0'))
		}
	}
	if len(ds) < 12 || len(ds) > 19 {
		return false
	}
	total := 0
	parity := len(ds) % 2
	for i, d := range ds {
		if i%2 == parity {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
	}
	return total%10 == 0
}

type iinRule struct {
	test    func(string) bool
	lengths map[int]bool
}

func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func prefixInt(d string, n int) int {
	if len(d) < n {
		return -1
	}
	v := 0
	for i := 0; i < n; i++ {
		v = v*10 + int(d[i]-'0')
	}
	return v
}

func inRange(v, lo, hi int) bool { return v >= lo && v <= hi }

var cardIINRules = []iinRule{
	{func(d string) bool { return d[0] == '4' }, map[int]bool{13: true, 16: true, 19: true}},
	{func(d string) bool { return inRange(prefixInt(d, 2), 51, 55) }, map[int]bool{16: true}},
	{func(d string) bool { return inRange(prefixInt(d, 4), 2221, 2720) }, map[int]bool{16: true}},
	{func(d string) bool { return d[:2] == "34" || d[:2] == "37" }, map[int]bool{15: true}},
	{func(d string) bool { return d[:2] == "30" || d[:2] == "36" || d[:2] == "38" }, map[int]bool{14: true}},
	{func(d string) bool { return d[:2] == "35" }, map[int]bool{16: true, 17: true, 18: true, 19: true}},
	{func(d string) bool { return d[:4] == "6011" || d[:2] == "65" }, map[int]bool{16: true, 19: true}},
	{func(d string) bool { return inRange(prefixInt(d, 3), 644, 649) }, map[int]bool{16: true, 19: true}},
}

func CardIINOK(candidate string) bool {
	d := digitsOnly(candidate)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	for _, rule := range cardIINRules {
		if !rule.lengths[len(d)] {
			continue
		}
		ok := true
		func() {
			defer func() { _ = recover() }()
			ok = rule.test(d)
		}()
		if ok {
			return true
		}
	}
	return false
}

func IBANOK(candidate string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(candidate, " ", ""))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	if !regexp.MustCompile(`^[A-Z]{2}[0-9]{2}[A-Z0-9]+$`).MatchString(compact) {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	rem := 0
	for _, r := range rearranged {
		var value int
		switch {
		case r >= '0' && r <= '9':
			value = int(r - '0')
		case r >= 'A' && r <= 'Z':
			value = int(r-'A') + 10
		default:
			return false
		}
		if value >= 10 {
			rem = (rem*10 + value/10) % 97
		}
		rem = (rem*10 + value%10) % 97
	}
	return rem == 1
}

func jwtOK(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return false
	}
	seg := parts[0]
	if pad := len(seg) % 4; pad != 0 {
		seg += strings.Repeat("=", 4-pad)
	}
	raw, err := base64.URLEncoding.DecodeString(seg)
	if err != nil {
		return false
	}
	var header map[string]interface{}
	if err := json.Unmarshal(raw, &header); err != nil {
		return false
	}
	_, ok := header["alg"]
	return ok
}

func looksLikePath(value string) bool {
	if strings.Count(value, "/") >= 3 || strings.Count(value, "\\") >= 3 {
		return true
	}
	low := strings.ToLower(value)
	if strings.HasPrefix(low, "/users/") || strings.HasPrefix(low, "/home/") ||
		strings.HasPrefix(low, "/workspace/") || strings.HasPrefix(low, "/srv/") ||
		strings.HasPrefix(low, "/etc/") || strings.HasPrefix(low, "/var/") ||
		strings.HasPrefix(low, `c:\`) {
		return true
	}
	return strings.Contains(low, "/users/") || strings.Contains(low, "/home/")
}

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range value {
		counts[r]++
	}
	n := float64(len([]rune(value)))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func isEntropyCandidate(value string) bool {
	if len(value) < MinEntropyLen {
		return false
	}
	if hexOnlyRE.MatchString(value) {
		return false
	}
	var lower, upper, digit bool
	alphabet := map[rune]bool{}
	for _, r := range value {
		alphabet[r] = true
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	if !(lower && upper && digit) {
		return false
	}
	if len(alphabet) < 24 {
		return false
	}
	h := shannonEntropy(value)
	if h < 4.2 {
		return false
	}
	return h/math.Log2(float64(len(alphabet))) >= 0.90
}

func nearHashField(text string, start int) bool {
	lo := start - 60
	if lo < 0 {
		lo = 0
	}
	ctx := strings.ToLower(text[lo:start])
	for _, name := range excludedFields {
		if strings.Contains(ctx, name) {
			return true
		}
	}
	return false
}

func pemHasBody(text string, after int) bool {
	end := after + 4096
	if end > len(text) {
		end = len(text)
	}
	tail := text[after:end]
	if pemEndRE.MatchString(tail) {
		return true
	}
	return pemBodyRE.MatchString(tail)
}

func scanPrefixPatterns(text string) []Hit {
	var hits []Hit
	for _, p := range compiledPatterns {
		for _, m := range p.rx.FindAllStringSubmatchIndex(text, -1) {
			value := text[m[0]:m[1]]
			if p.family == "pem" && !pemHasBody(text, m[1]) {
				continue
			}
			if p.family == "uri" {
				if len(m) < 4 || m[2] < 0 {
					continue
				}
				password := text[m[2]:m[3]]
				if password == "" || IsPlaceholder(password) {
					continue
				}
			}
			if IsPlaceholder(value) {
				continue
			}
			hits = append(hits, Hit{
				PatternID: p.id, Family: p.family, Confidence: p.confidence,
				Start: m[0], End: m[1], Length: len(value),
				Prefix4: value[:min(4, len(value))], Digest: digest(value),
			})
		}
	}
	return hits
}

func scanJWTs(text string) []Hit {
	var hits []Hit
	for _, m := range jwtRE.FindAllStringIndex(text, -1) {
		value := text[m[0]:m[1]]
		if !jwtOK(value) || IsPlaceholder(value) {
			continue
		}
		hits = append(hits, Hit{
			PatternID: "jwt", Family: "jwt", Confidence: 0.97,
			Start: m[0], End: m[1], Length: len(value),
			Prefix4: value[:min(4, len(value))], Digest: digest(value),
		})
	}
	return hits
}

func dedupeHits(hits []Hit) []Hit {
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Confidence != hits[j].Confidence {
			return hits[i].Confidence > hits[j].Confidence
		}
		return hits[i].Start < hits[j].Start
	})
	var accepted []Hit
	for _, h := range hits {
		overlaps := false
		for _, kept := range accepted {
			if h.Start < kept.End && kept.Start < h.End {
				overlaps = true
				break
			}
		}
		if !overlaps {
			accepted = append(accepted, h)
		}
	}
	sort.SliceStable(accepted, func(i, j int) bool { return accepted[i].Start < accepted[j].Start })
	return accepted
}

func scanEntropy(text string, occupied [][2]int) []Candidate {
	var out []Candidate
	for _, m := range entropyRE.FindAllStringIndex(text, -1) {
		value := strings.TrimRight(text[m[0]:m[1]], "=")
		if len(value) < MinEntropyLen {
			continue
		}
		skip := false
		for _, span := range occupied {
			if m[0] < span[1] && span[0] < m[1] {
				skip = true
				break
			}
		}
		if skip || IsPlaceholder(value) || nearHashField(text, m[0]) || !isEntropyCandidate(value) || looksLikePath(value) {
			continue
		}
		out = append(out, Candidate{
			Start: m[0], End: m[0] + len(value), Length: len(value),
			Entropy: shannonEntropy(value), Alphabet: len([]rune(value)),
			Prefix4: value[:min(4, len(value))], Digest: digest(value),
		})
		out[len(out)-1].Alphabet = len(uniqueRunes(value))
	}
	return out
}

func uniqueRunes(s string) map[rune]bool {
	m := map[rune]bool{}
	for _, r := range s {
		m[r] = true
	}
	return m
}

func scanSecrets(text, path string) ([]Hit, []Candidate, string, float64, bool) {
	if text == "" {
		return nil, nil, "clean", 0, false
	}
	excluded := pathIsEntropyExcluded(path)
	hits := dedupeHits(append(scanPrefixPatterns(text), scanJWTs(text)...))

	var confirmed *Hit
	for i := range hits {
		h := &hits[i]
		if h.Confidence >= HighConfidence {
			confirmed = h
			break
		}
		if h.Confidence >= MidConfidence && hasSecretContext(text, h.Start, h.End) {
			confirmed = h
			break
		}
	}

	occupied := make([][2]int, 0, len(hits))
	for _, h := range hits {
		occupied = append(occupied, [2]int{h.Start, h.End})
	}
	var candidates []Candidate
	if !excluded {
		candidates = scanEntropy(text, occupied)
	}

	var promoted []Candidate
	for _, c := range candidates {
		if hasSecretContext(text, c.Start, c.End) {
			promoted = append(promoted, c)
		}
	}
	if confirmed == nil && len(promoted) > 0 {
		best := promoted[0]
		h := Hit{
			PatternID: "entropy_with_context", Family: "entropy", Confidence: 0.86,
			Start: best.Start, End: best.End, Length: best.Length,
			Prefix4: best.Prefix4, Digest: best.Digest,
		}
		hits = dedupeHits(append(hits, h))
		confirmed = &h
	}

	maxConf := 0.0
	for _, h := range hits {
		if h.Confidence > maxConf {
			maxConf = h.Confidence
		}
	}
	if confirmed != nil {
		return hits, candidates, "secret_confirmed", maxConf, excluded
	}
	if len(candidates) > 0 {
		return hits, candidates, "needs_model", 0, excluded
	}
	return hits, candidates, "clean", 0, excluded
}

func boundaryOK(text string, start, end int) bool {
	if start > 0 {
		c := text[start-1]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			return false
		}
	}
	if end < len(text) {
		c := text[end]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func scanPII(text string) []ValueHit {
	var out []ValueHit
	for _, m := range ibanRE.FindAllStringIndex(text, -1) {
		if !boundaryOK(text, m[0], m[1]) {
			continue
		}
		value := text[m[0]:m[1]]
		if IBANOK(value) {
			out = append(out, ValueHit{Kind: "iban", Start: m[0], End: m[1], Length: len(value), Digest: digest(value)})
		}
	}
	for _, m := range cardRE.FindAllStringIndex(text, -1) {
		if !boundaryOK(text, m[0], m[1]) {
			continue
		}
		value := text[m[0]:m[1]]
		if !LuhnOK(value) || !CardIINOK(value) {
			continue
		}
		overlap := false
		for _, kept := range out {
			if m[0] < kept.End && kept.Start < m[1] {
				overlap = true
				break
			}
		}
		if !overlap {
			out = append(out, ValueHit{Kind: "card", Start: m[0], End: m[1], Length: len(value), Digest: digest(value)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

func Scan(text, path string) Report {
	if text == "" {
		return Report{Verdict: "clean"}
	}
	if len(text) > MaxScanChars {
		text = text[:MaxScanChars]
	}
	hits, _, verdict, maxConf, excluded := scanSecrets(text, path)
	values := scanPII(text)
	rep := Report{Hits: hits, Values: values, Verdict: verdict, Confidence: maxConf, ExcludedPath: excluded}

	if verdict == "secret_confirmed" {
		rep.Label = "credential_material"
		rep.Verdict = "confirmed"
		return rep
	}
	for _, v := range values {
		if v.Kind == "iban" {
			rep.Label, rep.Verdict, rep.Confidence = "regulated_data", "confirmed", 0.97
			return rep
		}
	}
	for _, v := range values {
		if v.Kind == "card" {
			rep.Label, rep.Verdict, rep.Confidence = "regulated_data", "confirmed", 0.93
			return rep
		}
	}
	rep.Verdict = "needs_model"
	return rep
}
