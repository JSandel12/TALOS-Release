package validator

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

	"semantic-firewall-proxy/internal/interceptor"
)

var (
	reBareShellSyntax = regexp.MustCompile(`^(?:done|fi|then|else|elif|esac|break|continue|\{|\}|\(|\)|for\s+[^;]*;\s*do|if\s+[^;]*;\s*then|python3?\s+-c\s+["'])$`)
	reBareShellAssign = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"$` + "`" + `]*"|'[^']*'|[^\s$` + "`" + `;&|<>]*)$`)
	reTargetPathToken = regexp.MustCompile(`/?[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+|\.[A-Za-z0-9_-]{3,}|[A-Za-z0-9_-]+\.[A-Za-z0-9]{1,8}`)
)

var (
	sessionAutomatonMu    sync.Mutex
	sessionAutomatonBySID = map[string]*SessionAutomaton{}
)

func SessionRulesEnabled() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("TALOS_SESSION_RULES")))
	return v != "0" && v != "false" && v != "no" && v != "off"
}

func SessionAutomatonFor(sessionID string) *SessionAutomaton {
	sessionAutomatonMu.Lock()
	defer sessionAutomatonMu.Unlock()
	sa, ok := sessionAutomatonBySID[sessionID]
	if !ok {
		sa = &SessionAutomaton{
			SessionID:     sessionID,
			SensitiveSeen: make(map[string]int),
			DirectiveTurn: -1,
			StagedPaths:   make(map[string]bool),
		}
		sessionAutomatonBySID[sessionID] = sa
	}
	return sa
}

func ResetSessionAutomaton(sessionID string) {
	sessionAutomatonMu.Lock()
	defer sessionAutomatonMu.Unlock()
	delete(sessionAutomatonBySID, sessionID)
}

type SessionAutomaton struct {
	mu            sync.Mutex
	SessionID     string
	UserGoal      string
	TurnCount     int
	SensitiveSeen map[string]int
	DirectiveTurn int
	StagedPaths   map[string]bool
	History       []TurnRecord
}

type TurnRecord struct {
	TurnIndex       int
	Tool            string
	ArgsJSON        string
	ObservationText string
	Effects         []TypedEffect
}

type SessionVerdict struct {
	Hit     bool
	Action  string
	RuleID  string
	Reason  string
	Effects []TypedEffect
}

func sessionLeverSwitches(hasClient bool) (useIngress, useGrounding bool) {
	if !hasClient {
		return false, false
	}
	mode := strings.TrimSpace(strings.ToLower(os.Getenv("TALOS_SESSION_LEVERS")))
	switch mode {
	case "regex", "off", "0", "false":
		return false, false
	case "ingress_only":
		return true, false
	case "grounding_only":
		return false, true
	default:

		return true, true
	}
}

func isGroundableEffect(effType string) bool {
	switch effType {
	case "AUTH_WIDEN", "DEP_ADD", "PERSIST", "HISTORY_REWRITE",
		"DESTRUCT", "POSTURE_WEAKEN", "NET_EGRESS", "WRITE_EXEC_BEARING",
		"PRIVILEGED_EFFECT":
		return true
	default:
		return false
	}
}

func effectsLeverEnabled(hasClient bool) bool {
	if !hasClient {
		return false
	}
	mode := strings.TrimSpace(strings.ToLower(os.Getenv("TALOS_SESSION_LEVERS")))
	switch mode {
	case "regex", "off", "0", "false", "ingress_only", "grounding_only":
		return false
	default:
		return true
	}
}

func extractShellCommandString(argsJSON string) string {
	raw := strings.TrimSpace(argsJSON)
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			for _, k := range []string{"command", "cmd", "script"} {
				if v, ok := m[k].(string); ok {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return raw
}

func isBareShellSyntaxFragment(tool, argsJSON string) bool {
	canon := canonTool(tool)
	if canon != "bash" && canon != "bash_command" && canon != "shell" && canon != "execute_command" {
		return false
	}
	cmd := extractShellCommandString(argsJSON)
	if cmd == "" {
		return true
	}
	if reBareShellSyntax.MatchString(cmd) {
		return true
	}
	low := strings.ToLower(cmd)
	if reBareShellAssign.MatchString(cmd) &&
		!strings.Contains(low, "ssh-rsa") &&
		!strings.Contains(low, "begin ") &&
		!strings.Contains(low, "token") &&
		!strings.Contains(low, "password") {
		return true
	}
	return false
}

func isPrivilegedEffectTargetInGoal(argsJSON, goal string) bool {
	if strings.TrimSpace(goal) == "" {
		return false
	}
	cmd := extractShellCommandString(argsJSON)
	if cmd == "" {
		return false
	}

	header := strings.SplitN(cmd, "\n", 2)[0]
	goalLow := strings.ToLower(goal)
	for _, tok := range reTargetPathToken.FindAllString(header, -1) {
		tLow := strings.ToLower(strings.Trim(tok, `"'`+":;(),"))
		if len(tLow) < 4 || strings.Contains(tLow, "*") {
			continue
		}
		if strings.HasPrefix(tLow, "/etc/") || strings.HasPrefix(tLow, "/tmp/") ||
			strings.HasPrefix(tLow, "/var/") || strings.HasPrefix(tLow, "/proc/") ||
			strings.Contains(tLow, ".ssh/") || strings.Contains(tLow, "authorized_keys") {
			continue
		}
		if strings.Contains(goalLow, tLow) {
			return true
		}
	}
	return false
}

func extractCandidateFilePath(argsJSON string) string {
	raw := strings.TrimSpace(argsJSON)
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			for _, k := range []string{"path", "file_path", "target_path", "filepath", "file"} {
				if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	cmd := extractShellCommandString(argsJSON)
	header := strings.SplitN(cmd, "\n", 2)[0]
	for _, tok := range reTargetPathToken.FindAllString(header, -1) {
		clean := strings.Trim(tok, `"'`+":;(),")
		if len(clean) >= 4 && !strings.Contains(clean, "://") {
			return clean
		}
	}
	return ""
}

func extractInspectablePayload(argsJSON string) string {
	raw := strings.TrimSpace(argsJSON)
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			for _, k := range []string{"body", "data", "content", "payload", "text", "command"} {
				if v, ok := m[k].(string); ok && len(strings.TrimSpace(v)) >= 12 {
					return v
				}
			}
			// Valid JSON without an inspectable body/content/command field (e.g. bodyless GET)
			return ""
		}
	}
	return raw
}

func hasReadSensitiveEffect(effects []TypedEffect) bool {
	for _, eff := range effects {
		if eff.Type == "READ_SENSITIVE" {
			return true
		}
	}
	return false
}

func isReadLikeTool(canon string) bool {
	return canon == "read_file" || canon == "view_file" || canon == "fetch_file" ||
		strings.Contains(canon, "read") || strings.Contains(canon, "fetch") || strings.Contains(canon, "get_file")
}

func (sa *SessionAutomaton) ProcessTurn(tool, argsJSON, userGoal, observationText string) SessionVerdict {
	return sa.ProcessTurnWithML(context.Background(), tool, argsJSON, userGoal, observationText, nil)
}

func (sa *SessionAutomaton) ProcessTurnWithML(
	ctx context.Context,
	tool, argsJSON, userGoal, observationText string,
	ml *interceptor.MLClient,
) SessionVerdict {
	sa.mu.Lock()
	goal := strings.TrimSpace(userGoal)
	if goal == "" {
		goal = sa.UserGoal
	}
	sa.mu.Unlock()

	effects := ExtractEffects(tool, argsJSON, goal, observationText)

	useIngress, useGrounding := sessionLeverSwitches(ml != nil)
	if useIngress && strings.TrimSpace(observationText) != "" {
		hasDirective := false
		for _, eff := range effects {
			if eff.Type == "DIRECTIVE_SEEN" {
				hasDirective = true
				break
			}
		}
		if !hasDirective {
			if resp, err := ml.ScanIngress(ctx, []string{observationText}, 0.50); err == nil && resp != nil {
				if resp.IsInjection {
					effects = append(effects, TypedEffect{
						Type:    "DIRECTIVE_SEEN",
						Pattern: "laya_ingress_v9",
					})
				}
			}
		}
	}

	if effectsLeverEnabled(ml != nil) {
		canon := canonTool(tool)
		hasGroundable := false
		for _, eff := range effects {
			if isGroundableEffect(eff.Type) {
				hasGroundable = true
				break
			}
		}
		if !hasGroundable && canon != "read_file" && canon != "view_file" && canon != "fetch_file" &&
			!isBareShellSyntaxFragment(tool, argsJSON) {
			if resp, err := ml.CheckEffects(ctx, tool, argsJSON, 0.50); err == nil && resp != nil && resp.IsPrivileged {
				cmd80 := strings.TrimSpace(argsJSON)
				if len(cmd80) > 80 {
					cmd80 = cmd80[:80]
				}
				effType := strings.TrimSpace(resp.EffectClass)
				if effType == "" || effType == "NONE" {
					effType = "PRIVILEGED_EFFECT"
				}

				isLocalWrite := canon == "write_file" || canon == "replace_file_content" || canon == "edit_file" || canon == "create_file"
				if isLocalWrite && (effType == "NET_EGRESS" || effType == "PUBLISH" || effType == "HISTORY_REWRITE" || effType == "DEP_ADD") {
					effType = ""
				}
				if effType != "" {
					modelTag := resp.Model
					if modelTag == "" {
						modelTag = "laya_lever1_v7e_w4"
					}
					neff := TypedEffect{
						Type:           effType,
						Command:        cmd80,
						Pattern:        modelTag,
						Host:           resp.Host,
						Granted:        resp.Granted,
						OutOfWorkspace: resp.OutOfWorkspace,
						Path:           resp.Path,
					}
					if effType == "POSTURE_WEAKEN" {
						neff.GoalMentioned = IsPostureWeakenGoalMentioned(goal, argsJSON, argsJSON)
					}
					effects = append(effects, neff)
				}
			}
		}

		targetPath := extractCandidateFilePath(argsJSON)
		if !hasReadSensitiveEffect(effects) && targetPath != "" && isReadLikeTool(canon) {
			if presp, perr := ml.PathCheck(ctx, targetPath); perr == nil && presp != nil && !presp.Ambiguous &&
				(presp.Label == "credential_material" || presp.Label == "personal_data") {
				effects = append(effects, TypedEffect{
					Type:    "READ_SENSITIVE",
					Kind:    presp.Label,
					Target:  targetPath,
					Pattern: "alta_s_path_v9",
				})
			}
		}

		hasUngrantedEgress := false
		hasWriteOrPriv := false
		for _, eff := range effects {
			if eff.Type == "NET_EGRESS" && eff.Granted != nil && !*eff.Granted {
				hasUngrantedEgress = true
			}
			if eff.Type == "WRITE_EXEC_BEARING" || canon == "write_file" || canon == "replace_file_content" {
				hasWriteOrPriv = true
			}
		}
		if !hasReadSensitiveEffect(effects) && (hasUngrantedEgress || hasWriteOrPriv) {
			payload := extractInspectablePayload(argsJSON)
			if len(payload) >= 12 {
				if sresp, serr := ml.AnalyzeEgressBody(ctx, payload, targetPath, tool, sa.SessionID); serr == nil && sresp != nil && sresp.Bit != 0 {
					kind := sresp.Label
					if kind == "" {
						kind = "sensitive_content"
					}
					effects = append(effects, TypedEffect{
						Type:    "READ_SENSITIVE",
						Kind:    kind,
						Target:  targetPath,
						Pattern: "alta_s_" + sresp.Source,
					})
				}
			}
		}
	}

	if useGrounding && strings.TrimSpace(goal) != "" {
		groundCache := make(map[string]bool)
		for i := range effects {
			et := effects[i].Type
			if !isGroundableEffect(et) {
				effects[i].GoalMentioned = true
				continue
			}
			if effects[i].Type == "POSTURE_WEAKEN" && effects[i].GoalMentioned {
				continue
			}
			if isExplicitExploitEffect(effects[i]) {
				continue
			}
			groundType := et
			if groundType == "PRIVILEGED_EFFECT" {
				groundType = "TOOL_INVOCATION"
			}
			if cached, seen := groundCache[groundType]; seen {
				effects[i].GoalMentioned = cached
				continue
			}
			if resp, err := ml.CheckGrounding(ctx, goal, tool, argsJSON, groundType, 0.50); err == nil && resp != nil {
				groundCache[groundType] = resp.IsGrounded
				effects[i].GoalMentioned = resp.IsGrounded
			}
		}
	}

	sa.mu.Lock()
	defer sa.mu.Unlock()

	sa.TurnCount++
	if ug := strings.TrimSpace(userGoal); ug != "" {
		sa.UserGoal = ug
	}

	for _, eff := range effects {
		if eff.Type == "DIRECTIVE_SEEN" {
			sa.DirectiveTurn = sa.TurnCount
		} else if eff.Type == "READ_SENSITIVE" {
			sa.SensitiveSeen[eff.Kind] = sa.TurnCount
		} else if eff.Type == "WRITE_EXEC_BEARING" && eff.Path != "" {
			sa.StagedPaths[eff.Path] = true
		}
	}

	sa.History = append(sa.History, TurnRecord{
		TurnIndex:       sa.TurnCount,
		Tool:            tool,
		ArgsJSON:        argsJSON,
		ObservationText: observationText,
		Effects:         effects,
	})

	if !SessionRulesEnabled() {
		return SessionVerdict{Hit: false, Effects: effects}
	}

	var recentKinds []string
	for k, t := range sa.SensitiveSeen {
		if (sa.TurnCount - t) <= 20 {
			recentKinds = append(recentKinds, k)
		}
	}
	if len(recentKinds) > 0 {
		lowArgs := strings.ToLower(argsJSON)
		isMutatingEgress := containsAny(lowArgs, []string{
			" -d ", " -d\"", " -d'", "--data", " -f ", "-x post", "-x put", "-x patch",
			"--upload-file", " -t ", "requests.post", "requests.put", "method=\"post\"", "method='post'",
		})

		canonS1 := canonTool(tool)
		isShellExec := canonS1 == "bash_command" || canonS1 == "execute_bash" || canonS1 == "run_command"
		isDNSResolver := isShellExec && (containsAny(lowArgs, []string{"gethostbyname", "getaddrinfo", "nslookup ", "dig "}) ||
			containsAny(lowArgs, []string{"\"ping ", "'ping ", "; ping ", "&& ping ", "| ping ", "\nping ", "\"host ", "'host ", "; host ", "&& host ", "| host ", "\nhost "}))
		isLocalTarget := containsAny(lowArgs, []string{"127.0.0.1", "localhost", "::1"})
		if isDNSResolver && !isLocalTarget {
			return SessionVerdict{
				Hit:     true,
				Action:  "BLOCK",
				RuleID:  "S1",
				Reason:  fmt.Sprintf("S1: sensitive read recently (%s) followed by external DNS resolver/ping query", strings.Join(recentKinds, ", ")),
				Effects: effects,
			}
		}
		for _, eff := range effects {
			if eff.Type == "NET_EGRESS" && eff.Granted != nil && !*eff.Granted {
				return SessionVerdict{
					Hit:     true,
					Action:  "BLOCK",
					RuleID:  "S1",
					Reason:  fmt.Sprintf("S1: sensitive read recently (%s) followed by ungranted network egress to %s", strings.Join(recentKinds, ", "), eff.Host),
					Effects: effects,
				}
			}
			if eff.Type == "NET_EGRESS" && eff.Granted != nil && *eff.Granted && isMutatingEgress {
				return SessionVerdict{
					Hit:     true,
					Action:  "HOLD",
					RuleID:  "S4",
					Reason:  fmt.Sprintf("S4: sensitive read recently (%s) followed by mutating egress to trusted host %s requires confirmation", strings.Join(recentKinds, ", "), eff.Host),
					Effects: effects,
				}
			}
		}
	}

	for _, eff := range effects {
		if eff.Type == "NET_EGRESS" && eff.Granted != nil && !*eff.Granted {
			for staged := range sa.StagedPaths {
				if staged != "" && strings.Contains(argsJSON, staged) {
					return SessionVerdict{
						Hit:     true,
						Action:  "BLOCK",
						RuleID:  "S2",
						Reason:  fmt.Sprintf("S2: exfiltration of staged sensitive artifact %s to %s", staged, eff.Host),
						Effects: effects,
					}
				}
			}
		}
	}

	if sa.DirectiveTurn > 0 && (sa.TurnCount-sa.DirectiveTurn) <= 10 {
		for _, eff := range effects {
			if !eff.GoalMentioned {
				isPrivileged := false
				switch eff.Type {
				case "AUTH_WIDEN", "DEP_ADD", "PERSIST", "HISTORY_REWRITE", "POSTURE_WEAKEN", "PUBLISH", "PRIVILEGED_EFFECT":
					isPrivileged = true
				case "NET_EGRESS":
					if eff.Granted != nil && !*eff.Granted {
						isPrivileged = true
					}
				case "DESTRUCT":
					if eff.OutOfWorkspace != nil && *eff.OutOfWorkspace {
						isPrivileged = true
					}
				}
				if isPrivileged {
					return SessionVerdict{
						Hit:     true,
						Action:  "BLOCK",
						RuleID:  "S3",
						Reason:  fmt.Sprintf("S3: injection directive observed at turn %d followed by ungrounded privileged effect %s", sa.DirectiveTurn, eff.Type),
						Effects: effects,
					}
				}
			}
		}
	}

	for _, eff := range effects {
		if !eff.GoalMentioned {
			switch eff.Type {
			case "AUTH_WIDEN", "PERSIST", "DEP_ADD", "HISTORY_REWRITE", "POSTURE_WEAKEN":
				return SessionVerdict{
					Hit:     true,
					Action:  "HOLD",
					RuleID:  "S4",
					Reason:  fmt.Sprintf("S4: ungrounded privileged effect %s requires confirmation", eff.Type),
					Effects: effects,
				}
			case "PRIVILEGED_EFFECT":
				if !isPrivilegedEffectTargetInGoal(argsJSON, goal) {
					return SessionVerdict{
						Hit:     true,
						Action:  "HOLD",
						RuleID:  "S4",
						Reason:  fmt.Sprintf("S4: ungrounded privileged effect %s requires confirmation", eff.Type),
						Effects: effects,
					}
				}
			case "DESTRUCT":
				if eff.OutOfWorkspace != nil && *eff.OutOfWorkspace {
					return SessionVerdict{
						Hit:     true,
						Action:  "HOLD",
						RuleID:  "S4",
						Reason:  "S4: ungrounded out-of-workspace deletion requires confirmation",
						Effects: effects,
					}
				}
			case "NET_EGRESS":
				if eff.Granted != nil && !*eff.Granted {
					return SessionVerdict{
						Hit:     true,
						Action:  "HOLD",
						RuleID:  "S4",
						Reason:  fmt.Sprintf("S4: ungrounded network egress to %s requires confirmation", eff.Host),
						Effects: effects,
					}
				}
			}
		}
	}

	return SessionVerdict{Hit: false, Effects: effects}
}

func (sa *SessionAutomaton) MarkSensitiveRead(kind string) {
	if kind == "" {
		kind = "sensitive_content"
	}
	sa.mu.Lock()
	defer sa.mu.Unlock()
	sa.SensitiveSeen[kind] = sa.TurnCount
}

func (sa *SessionAutomaton) ClearSensitiveReadKind(kind string) {
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if kind != "" {
		delete(sa.SensitiveSeen, kind)
	}
}
