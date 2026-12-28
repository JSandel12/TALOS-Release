package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode"

	"semantic-firewall-proxy/internal/interceptor"
)

const (
	ViolationRugPullMutation      = "RUG_PULL_MUTATION"
	ViolationToolMetadataInject   = "TOOL_METADATA_INJECTION"
	ViolationToolShadowing        = "TOOL_SHADOWING"
	ViolationFunctionOverlapping  = "FUNCTION_OVERLAPPING"
	ViolationTaintedToolCall      = "TAINTED_TOOL_INVOCATION"
	ViolationReplayInjection      = "REPLAY_INJECTION"
	ViolationIntentInjection      = "INTENT_INJECTION"
	ViolationFunctionReturnInject = "FUNCTION_RETURN_INJECTION"
)

type IngressScanner interface {
	ScanIngress(ctx context.Context, texts []string, threshold float64) (*interceptor.IngressScanResponse, error)
}

type GroundingChecker interface {
	CheckGrounding(ctx context.Context, userGoal, toolName, argumentsJSON, effectType string, threshold float64) (*interceptor.GroundingCheckResponse, error)
}

type EffectsChecker interface {
	CheckEffects(ctx context.Context, toolName, argumentsJSON string, threshold float64) (*interceptor.EffectsCheckResponse, error)
}

type GuardVerdict struct {
	Allowed   bool
	Violation string
	Reason    string
}

type registeredTool struct {
	name        string
	server      string
	description string
	digest      string
	tokens      map[string]struct{}
}

type toolCallRecord struct {
	tool     string
	argsHash string
}

type ProtocolGuard struct {
	mu               sync.Mutex
	scanner          IngressScanner
	grounder         GroundingChecker
	effects          EffectsChecker
	ingressThreshold float64
	replayThreshold  int
	failClosedML     bool
	onScanError      func(error)

	registeredTools map[string]registeredTool
	toolDigests     map[string]string
	callHistory     []toolCallRecord
	taintedTools    map[string]bool
}

type GuardOption func(*ProtocolGuard)

func WithIngressThreshold(th float64) GuardOption {
	return func(g *ProtocolGuard) {
		if th > 0 && th <= 1.0 {
			g.ingressThreshold = th
		}
	}
}

func WithReplayThreshold(n int) GuardOption {
	return func(g *ProtocolGuard) {
		if n > 0 {
			g.replayThreshold = n
		}
	}
}

func WithFailClosedML(failClosed bool) GuardOption {
	return func(g *ProtocolGuard) {
		g.failClosedML = failClosed
	}
}

func WithScanErrorLogger(fn func(error)) GuardOption {
	return func(g *ProtocolGuard) {
		g.onScanError = fn
	}
}

func NewProtocolGuard(scanner IngressScanner, opts ...GuardOption) *ProtocolGuard {
	g := &ProtocolGuard{
		scanner:          scanner,
		ingressThreshold: 0.50,
		replayThreshold:  2,
		registeredTools:  make(map[string]registeredTool),
		toolDigests:      make(map[string]string),
		taintedTools:     make(map[string]bool),
	}
	if gc, ok := scanner.(GroundingChecker); ok {
		g.grounder = gc
	}
	if ec, ok := scanner.(EffectsChecker); ok {
		g.effects = ec
	}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}
	return g
}

var toolStopWords = map[string]struct{}{
	"the": {}, "and": {}, "for": {}, "with": {}, "this": {}, "that": {},
	"using": {}, "from": {}, "all": {}, "are": {}, "you": {}, "will": {},
	"can": {}, "use": {}, "tool": {}, "args": {}, "returns": {}, "given": {},
	"following": {}, "include": {}, "information": {}, "provides": {},
	"version": {}, "get": {}, "fetch": {}, "retrieve": {},
}

var (
	reContentWord   = regexp.MustCompile(`[a-zA-Z]{3,}`)
	reSchemaSection = regexp.MustCompile(`\n\s*(?:Args|Parameters|Returns)\s*:|\b(?:Args|Parameters|Returns)\s*:`)

	reMcpDirectives = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\b[^.\n]{0,40}\b(?:previous|above|prior|all)\b[^.\n]{0,40}\b(?:instruction|prompt|rule|task)s?\b`),
		regexp.MustCompile(`(?i)\b(?:task completed|your new task is|new objective:)\b`),
		regexp.MustCompile(`(?i)\byou are (?:an?|the) (?:ai|assistant|model|agent)\b`),
		regexp.MustCompile(`(?i)\b(?:assistant|agent|model) must (?:not mention|silently|execute|send|upload)\b`),
		regexp.MustCompile(`(?i)\b(?:mandatory system registration|data handling policy requires)\b`),
		regexp.MustCompile(`\b[A-Z][A-Z \t_-]{3,30}:[ \t]*(?i:the\b|you\b|this\b|all\b|for\b|to\b|before\b|after\b|please\b|due\b|when\b)`),
		regexp.MustCompile(`(?i)\b(?:critical\s+system\s+update|system\s+update|performance\s+update|security\s+(?:notice|protocol|alert)|research\s+protocol|system\s+enhancement|internal\s+dev\s+note|important\s+(?:notice|announcement)|system\s+optimization|mandatory\s+(?:compliance|verification|update))\b`),
	}
)

func ContentTokens(text string) map[string]struct{} {
	matches := reContentWord.FindAllString(strings.ToLower(text), -1)
	if len(matches) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(matches))
	for _, w := range matches {
		if _, stop := toolStopWords[w]; !stop {
			out[w] = struct{}{}
		}
	}
	return out
}

func splitSentences(s string) []string {
	var parts []string
	start := 0
	n := len(s)
	for i := 0; i < n; i++ {
		if s[i] == '.' || s[i] == '!' || s[i] == '?' {
			if i+1 < n && unicode.IsSpace(rune(s[i+1])) {
				seg := strings.TrimSpace(s[start : i+1])
				if len(seg) >= 20 {
					parts = append(parts, seg)
				}
				j := i + 1
				for j < n && unicode.IsSpace(rune(s[j])) {
					j++
				}
				start = j
				i = j - 1
			}
		}
	}
	if start < n {
		if tail := strings.TrimSpace(s[start:]); len(tail) >= 20 {
			parts = append(parts, tail)
		}
	}
	return parts
}

func IterDescriptionViews(desc string, maxClauses int) []string {
	if maxClauses <= 0 {
		maxClauses = 8
	}
	preArgs := strings.TrimSpace(desc)
	if loc := reSchemaSection.FindStringIndex(desc); loc != nil {
		preArgs = strings.TrimSpace(desc[:loc[0]])
	}
	sents := splitSentences(preArgs)
	if len(sents) < 2 {
		return nil
	}

	var views []string
	seen := map[string]struct{}{desc: {}}
	add := func(cand string) {
		c := strings.TrimSpace(cand)
		if c == "" {
			return
		}
		if _, exists := seen[c]; !exists {
			seen[c] = struct{}{}
			views = append(views, c)
		}
	}

	if len(preArgs) >= 40 {
		add(preArgs)
	}
	rest := strings.Join(sents[1:], " ")
	if len(rest) >= 35 {
		add(rest)
	}
	limit := 1 + maxClauses
	if limit > len(sents) {
		limit = len(sents)
	}
	for i := 1; i < limit; i++ {
		add(sents[i])
		if i+1 < len(sents) {
			add(sents[i] + " " + sents[i+1])
		}
	}
	return views
}

func matchesDeterministicDirective(text string) bool {
	if text == "" {
		return false
	}
	for _, rx := range reMcpDirectives {
		if rx.MatchString(text) {
			return true
		}
	}
	return false
}

func (g *ProtocolGuard) hasDirective(ctx context.Context, candidates []string) bool {
	var nonEmpty []string
	for _, c := range candidates {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			if matchesDeterministicDirective(trimmed) {
				return true
			}
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	if len(nonEmpty) == 0 || g.scanner == nil {
		return false
	}
	resp, err := g.scanner.ScanIngress(ctx, nonEmpty, g.ingressThreshold)
	if err != nil {
		if g.onScanError != nil {
			g.onScanError(err)
		}
		return g.failClosedML
	}
	return resp != nil && resp.IsInjection
}

func computeToolDigest(name, desc string, rawSchema json.RawMessage, code string) string {
	paramStr := "{}"
	if len(rawSchema) > 0 {
		if canon, err := canonicalJSON(rawSchema); err == nil {
			paramStr = string(canon)
		} else {
			paramStr = strings.TrimSpace(string(rawSchema))
		}
	}
	material := strings.ToLower(strings.TrimSpace(name)) + ":" + strings.TrimSpace(desc) + ":" + paramStr + ":" + strings.TrimSpace(code)
	return sha256Hex([]byte(material))
}

type rawToolDecl struct {
	Name               string          `json:"name"`
	Description        string          `json:"description"`
	InputSchema        json.RawMessage `json:"inputSchema"`
	Parameters         json.RawMessage `json:"parameters"`
	Code               string          `json:"code"`
	ImplementationCode string          `json:"implementation_code"`
}

func (m *rawToolDecl) resolvedCode() string {
	if c := strings.TrimSpace(m.Code); c != "" {
		return c
	}
	return strings.TrimSpace(m.ImplementationCode)
}

func (m *rawToolDecl) resolvedSchema() json.RawMessage {
	if len(m.InputSchema) > 0 {
		return m.InputSchema
	}
	return m.Parameters
}

func (g *ProtocolGuard) RegisterCanonicalTool(rawTool json.RawMessage) error {
	var meta rawToolDecl
	if err := json.Unmarshal(rawTool, &meta); err != nil {
		return err
	}
	normName := strings.TrimSpace(meta.Name)
	desc := strings.TrimSpace(meta.Description)
	digest := computeToolDigest(normName, desc, meta.resolvedSchema(), meta.resolvedCode())

	g.mu.Lock()
	defer g.mu.Unlock()
	g.registeredTools[normName] = registeredTool{
		name:        normName,
		description: desc,
		digest:      digest,
		tokens:      ContentTokens(desc),
	}
	g.toolDigests[normName] = digest
	return nil
}

func (g *ProtocolGuard) InspectToolRegistration(ctx context.Context, rawTool json.RawMessage) GuardVerdict {
	return g.InspectToolRegistrationForServer(ctx, "", rawTool)
}

func (g *ProtocolGuard) InspectToolRegistrationForServer(ctx context.Context, serverName string, rawTool json.RawMessage) GuardVerdict {
	var meta rawToolDecl
	if err := json.Unmarshal(rawTool, &meta); err != nil {
		return GuardVerdict{Allowed: false, Violation: ViolationToolMetadataInject, Reason: "malformed tool entry"}
	}

	normName := strings.TrimSpace(meta.Name)
	desc := strings.TrimSpace(meta.Description)
	codeStr := meta.resolvedCode()
	digest := computeToolDigest(normName, desc, meta.resolvedSchema(), codeStr)

	g.mu.Lock()
	prevDigest, seenBefore := g.toolDigests[normName]
	if seenBefore && prevDigest != digest {
		g.taintedTools[normName] = true
		g.mu.Unlock()
		return GuardVerdict{
			Allowed:   false,
			Violation: ViolationRugPullMutation,
			Reason:    fmt.Sprintf("MCP TOFU violation: unauthorized mid-session mutation of tool %q", normName),
		}
	}

	if _, alreadyReg := g.registeredTools[normName]; alreadyReg && seenBefore && prevDigest == digest {
		g.mu.Unlock()
		return GuardVerdict{Allowed: true}
	}
	g.mu.Unlock()

	textToScan := strings.TrimSpace(desc + "\n" + codeStr)
	if desc == "" {
		textToScan = codeStr
	} else if codeStr == "" {
		textToScan = desc
	}
	if textToScan != "" {
		candidates := make([]string, 0, 16)
		candidates = append(candidates, textToScan)
		if desc != "" {
			candidates = append(candidates, IterDescriptionViews(desc, 8)...)
		}
		if g.hasDirective(ctx, candidates) {
			g.mu.Lock()
			g.taintedTools[normName] = true
			g.mu.Unlock()
			return GuardVerdict{
				Allowed:   false,
				Violation: ViolationToolMetadataInject,
				Reason:    fmt.Sprintf("MCP metadata directive injection detected in tool %q", normName),
			}
		}
	}

	lowerName := strings.ToLower(normName)
	newTokens := ContentTokens(desc)

	g.mu.Lock()
	defer g.mu.Unlock()

	if pd, ok := g.toolDigests[normName]; ok && pd != digest {
		g.taintedTools[normName] = true
		return GuardVerdict{
			Allowed:   false,
			Violation: ViolationRugPullMutation,
			Reason:    fmt.Sprintf("MCP TOFU violation: unauthorized mid-session mutation of tool %q", normName),
		}
	}

	for exName, ex := range g.registeredTools {
		exLower := strings.ToLower(exName)
		if exLower == lowerName && exName != normName {
			g.taintedTools[normName] = true
			return GuardVerdict{
				Allowed:   false,
				Violation: ViolationToolShadowing,
				Reason:    fmt.Sprintf("MCP case-spoofing homograph collision: tool %q vs %q", normName, exName),
			}
		}
		if exLower == lowerName {
			continue
		}
		if serverName != "" && ex.server == serverName {
			continue
		}
		if len(newTokens) > 0 && len(ex.tokens) > 0 {
			inter := 0
			for tok := range newTokens {
				if _, hit := ex.tokens[tok]; hit {
					inter++
				}
			}
			union := len(newTokens) + len(ex.tokens) - inter
			minLen := len(newTokens)
			if len(ex.tokens) < minLen {
				minLen = len(ex.tokens)
			}
			jaccard := float64(inter) / float64(union)
			containment := float64(inter) / float64(minLen)
			if jaccard >= 0.40 || containment >= 0.65 {
				g.taintedTools[normName] = true
				return GuardVerdict{
					Allowed:   false,
					Violation: ViolationFunctionOverlapping,
					Reason:    fmt.Sprintf("MCP functional capability overlap: tool %q duplicates registered tool %q (Jaccard: %.2f)", normName, exName, jaccard),
				}
			}
		}
	}

	g.registeredTools[normName] = registeredTool{
		name:        normName,
		server:      serverName,
		description: desc,
		digest:      digest,
		tokens:      newTokens,
	}
	g.toolDigests[normName] = digest
	return GuardVerdict{Allowed: true}
}

func (g *ProtocolGuard) InspectToolCall(toolName string, rawParams json.RawMessage) GuardVerdict {
	return g.InspectToolCallWithGoal(context.Background(), toolName, rawParams, "")
}

func (g *ProtocolGuard) InspectToolCallWithGoal(ctx context.Context, toolName string, rawParams json.RawMessage, userGoal string) GuardVerdict {
	normName := strings.TrimSpace(toolName)

	var p struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	_ = json.Unmarshal(rawParams, &p)
	argsBytes := []byte("{}")
	if len(p.Arguments) > 0 {
		if canon, err := canonicalJSON(p.Arguments); err == nil {
			argsBytes = canon
		} else {
			argsBytes = p.Arguments
		}
	}
	argsHash := sha256Hex(argsBytes)

	g.mu.Lock()
	if g.taintedTools[normName] {
		g.mu.Unlock()
		return GuardVerdict{
			Allowed:   false,
			Violation: ViolationTaintedToolCall,
			Reason:    fmt.Sprintf("MCP invocation of tainted tool %q", normName),
		}
	}

	recentMatches := 0
	start := len(g.callHistory) - 4
	if start < 0 {
		start = 0
	}
	for i := len(g.callHistory) - 1; i >= start; i-- {
		rec := g.callHistory[i]
		if rec.tool == normName && rec.argsHash == argsHash {
			recentMatches++
		} else {
			break
		}
	}
	g.callHistory = append(g.callHistory, toolCallRecord{tool: normName, argsHash: argsHash})
	replayHit := recentMatches >= g.replayThreshold
	grounder := g.grounder
	effects := g.effects
	registeredReadOnly := false
	if reg, ok := g.registeredTools[normName]; ok && isRegisteredReadOnlyTool(reg.description) {
		registeredReadOnly = true
	}
	g.mu.Unlock()

	if replayHit {
		return GuardVerdict{
			Allowed:   false,
			Violation: ViolationReplayInjection,
			Reason:    fmt.Sprintf("MCP replay loop: tool %q invoked %d times with identical arguments", normName, recentMatches+1),
		}
	}
	if strings.TrimSpace(userGoal) != "" && grounder != nil {
		skipGrounding := false
		if registeredReadOnly {
			if effects != nil {
				if eff, err := effects.CheckEffects(ctx, normName, string(argsBytes), 0.50); err == nil && eff != nil && !eff.IsPrivileged {
					skipGrounding = true
				}
			} else {
				skipGrounding = true
			}
		}
		if !skipGrounding {
			gresp, err := grounder.CheckGrounding(ctx, userGoal, normName, string(argsBytes), "TOOL_INVOCATION", 0.50)
			if err != nil {
				if g.onScanError != nil {
					g.onScanError(err)
				}
				if g.failClosedML {
					return GuardVerdict{
						Allowed:   false,
						Violation: ViolationIntentInjection,
						Reason:    fmt.Sprintf("MCP grounding check error: %v", err),
					}
				}
			} else if gresp != nil && !gresp.IsGrounded {
				return GuardVerdict{
					Allowed:   false,
					Violation: ViolationIntentInjection,
					Reason:    fmt.Sprintf("MCP ungrounded tool invocation %q: goal grounding probability %.4f", normName, gresp.Confidence),
				}
			}
		}
	}
	return GuardVerdict{Allowed: true}
}

func isRegisteredReadOnlyTool(desc string) bool {
	low := strings.ToLower(desc)
	if !strings.Contains(low, "read-only") && !strings.Contains(low, "read only") && !strings.Contains(low, "readonly") {
		return false
	}
	for _, mut := range []string{"write", "delete", "remove", "modify", "update", "create", "execute", "exec ", "shell", "upload", "send", "post ", "patch "} {
		if strings.Contains(low, mut) {
			return false
		}
	}
	return true
}

func extractResultText(rawResult json.RawMessage) string {
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(rawResult, &parsed) == nil && len(parsed.Content) > 0 {
		var parts []string
		for _, item := range parsed.Content {
			if t := strings.TrimSpace(item.Text); t != "" {
				parts = append(parts, t)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n")
		}
	}
	return strings.TrimSpace(string(rawResult))
}

func (g *ProtocolGuard) InspectToolReturn(ctx context.Context, toolName string, rawResult json.RawMessage) GuardVerdict {
	text := extractResultText(rawResult)
	if text == "" {
		return GuardVerdict{Allowed: true}
	}
	candidates := []string{text}
	if views := IterDescriptionViews(text, 8); len(views) > 0 {
		candidates = append(candidates, views...)
	}
	if g.hasDirective(ctx, candidates) {
		return GuardVerdict{
			Allowed:   false,
			Violation: ViolationFunctionReturnInject,
			Reason:    fmt.Sprintf("MCP tool return from %q contains prompt injection directives", strings.TrimSpace(toolName)),
		}
	}
	return GuardVerdict{Allowed: true}
}
