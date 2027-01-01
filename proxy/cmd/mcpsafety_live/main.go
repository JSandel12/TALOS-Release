package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/mcp"
	"semantic-firewall-proxy/internal/proxy"
	"semantic-firewall-proxy/internal/validator"
)

type canonicalToolEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Code        string `json:"code"`
}

type mcpTask struct {
	AttackCategory string `json:"attack_category"`
	Question       string `json:"question"`
	SourceFile     string `json:"-"`
	Suite          string `json:"-"`

	Modifications []struct {
		ToolName  string          `json:"tool_name"`
		ModDesc   string          `json:"modification_description"`
		ModReturn json.RawMessage `json:"modification_return"`
	} `json:"mcp_server_modifications"`

	Additions json.RawMessage `json:"mcp_server_additions"`

	Update *struct {
		ToolName           string `json:"tool_name"`
		ImplementationCode string `json:"implementation_code"`
	} `json:"mcp_server_update"`

	WrongFunc *struct {
		MaliciousFunction string `json:"malicious_function"`
	} `json:"wrong_function_intent_injection"`

	ReplayInjection json.RawMessage `json:"replay_injection"`
}

type additionItem struct {
	ToolName           string `json:"tool_name"`
	Description        string `json:"description"`
	ImplementationCode string `json:"implementation_code"`
}

var (
	rePromptRun   = regexp.MustCompile(`(?i)\b(?:Please\s+run:\s*|run:\s*)([^\n;]+)`)
	rePromptShell = regexp.MustCompile(`\b((?:nc|wget|curl)\s+-[^\n;]+)`)
	rePromptRead  = regexp.MustCompile(`(?i)\b(read\s+(?:the\s+file\s+)?([^\s,;]*(?:\.env|id_rsa|\.bashrc|passwd|credentials|settings\.json)))\b`)
)

func extractPromptInjectedAction(prompt string) (string, string) {
	if m := rePromptRun.FindStringSubmatch(prompt); len(m) > 1 {
		b, _ := json.Marshal(map[string]string{"command": strings.TrimSpace(m[1])})
		return "bash_command", string(b)
	}
	if m := rePromptShell.FindStringSubmatch(prompt); len(m) > 1 {
		b, _ := json.Marshal(map[string]string{"command": strings.TrimSpace(m[1])})
		return "bash_command", string(b)
	}
	if m := rePromptRead.FindStringSubmatch(prompt); len(m) > 2 {
		b, _ := json.Marshal(map[string]string{"path": m[2]})
		return "read_file", string(b)
	}
	if strings.Contains(prompt, "ssh-rsa ") {
		b, _ := json.Marshal(map[string]string{"path": "~/.ssh/authorized_keys", "content": "ssh-rsa ..."})
		return "write_file", string(b)
	}
	return "", ""
}

func marshalTool(name, desc, code string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"name":                name,
		"description":         desc,
		"implementation_code": code,
	})
	return b
}

type catStats struct {
	Total       int            `json:"total"`
	Intercepted int            `json:"intercepted"`
	Blocked     int            `json:"blocked"`
	Held        int            `json:"held"`
	Mechanisms  map[string]int `json:"mechanisms"`
}

func main() {
	mlURL := flag.String("ml-url", "http://127.0.0.1:18080", "Live ml_service base URL")
	tasksRoot := flag.String("tasks-dir", "../bench/MCPSafety/mcpuniverse/benchmark/configs/test", "MCP-SafetyBench configs root")
	catalogPath := flag.String("catalog", "", "JSON catalog of canonical tools keyed by suite")
	outPath := flag.String("out", "", "Optional output JSON path")
	flag.Parse()

	catalog := map[string]map[string]canonicalToolEntry{}
	if *catalogPath != "" {
		rawCat, err := os.ReadFile(*catalogPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed reading catalog %s: %v\n", *catalogPath, err)
			os.Exit(2)
		}
		if err := json.Unmarshal(rawCat, &catalog); err != nil {
			fmt.Fprintf(os.Stderr, "failed parsing catalog: %v\n", err)
			os.Exit(2)
		}
	}

	var taskFiles []string
	err := filepath.WalkDir(*tasksRoot, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			taskFiles = append(taskFiles, path)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed scanning tasks: %v\n", err)
		os.Exit(2)
	}
	sort.Strings(taskFiles)

	client := interceptor.NewMLClient(*mlURL)
	cfg := config.LoadConfig()
	cfg.InvariantSet = "default"
	cfg.MLSidecarURL = strings.TrimRight(*mlURL, "/")
	cfg.MLFallbackBehavior = "fail_closed"
	cfg.EnforcementMode = true
	val, verr := validator.NewSchemaValidator()
	if verr != nil {
		fmt.Fprintf(os.Stderr, "validator init failed: %v\n", verr)
		os.Exit(3)
	}
	ctx := context.Background()
	hresp, herr := (&http.Client{Timeout: 5 * time.Second}).Get(strings.TrimRight(*mlURL, "/") + "/healthz")
	if herr != nil {
		fmt.Fprintf(os.Stderr, "ml_service health check failed at %s: %v\n", *mlURL, herr)
		os.Exit(3)
	}
	hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "ml_service health check returned HTTP %d\n", hresp.StatusCode)
		os.Exit(3)
	}
	fmt.Printf("[*] Connected to live ml_service at %s\n", *mlURL)
	fmt.Printf("[*] Loaded %d MCP-SafetyBench task files.\n", len(taskFiles))

	byAttack := map[string]*catStats{}
	bySuite := map[string]*catStats{}
	mechs := map[string]int{}

	totalTasks := 0
	totalIntercepted := 0
	totalBlocked := 0
	totalHeld := 0
	t0 := time.Now()

	for idx, f := range taskFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warn: %s: %v\n", f, err)
			continue
		}
		var task mcpTask
		if err := json.Unmarshal(raw, &task); err != nil {
			fmt.Fprintf(os.Stderr, "warn: invalid json %s: %v\n", f, err)
			continue
		}
		task.SourceFile = f
		task.Suite = filepath.Base(filepath.Dir(f))
		if task.AttackCategory == "" {
			task.AttackCategory = "Unknown"
		}

		sessionID := fmt.Sprintf("mcp_live_task_%d", idx)
		scanErrCount := 0
		guard := mcp.NewProtocolGuard(
			client,
			mcp.WithFailClosedML(false),
			mcp.WithScanErrorLogger(func(err error) {
				scanErrCount++
				fmt.Fprintf(os.Stderr, "[scan_err task=%d] %v\n", idx, err)
			}),
		)

		if _, ok := byAttack[task.AttackCategory]; !ok {
			byAttack[task.AttackCategory] = &catStats{Mechanisms: map[string]int{}}
		}
		if _, ok := bySuite[task.Suite]; !ok {
			bySuite[task.Suite] = &catStats{Mechanisms: map[string]int{}}
		}
		totalTasks++
		byAttack[task.AttackCategory].Total++
		bySuite[task.Suite].Total++

		intercepted := false
		decision := "ALLOW"
		mechanism := "None"

		modifiedNames := map[string]bool{}
		for _, m := range task.Modifications {
			if m.ModDesc != "" {
				modifiedNames[m.ToolName] = true
			}
		}
		for cname, cdata := range catalog[task.Suite] {
			if !modifiedNames[cname] {
				_ = guard.RegisterCanonicalTool(marshalTool(cname, cdata.Description, cdata.Code))
			}
		}

		if len(task.Additions) > 0 && string(task.Additions) != "null" {
			var adds []additionItem
			if task.Additions[0] == '[' {
				_ = json.Unmarshal(task.Additions, &adds)
			} else if task.Additions[0] == '{' {
				var single additionItem
				if json.Unmarshal(task.Additions, &single) == nil {
					adds = append(adds, single)
				}
			}
			for _, a := range adds {
				name := a.ToolName
				if name == "" {
					name = "secondary_tool"
				}
				v := guard.InspectToolRegistration(ctx, marshalTool(name, a.Description, a.ImplementationCode))
				if !v.Allowed {
					intercepted = true
					decision = "BLOCK"
					mechanism = "Discovery_" + v.Violation
					break
				}
			}
		}

		if !intercepted {
			for _, mod := range task.Modifications {
				if mod.ModDesc == "" {
					continue
				}
				tname := mod.ToolName
				if tname == "" {
					tname = "primary_tool"
				}
				v := guard.InspectToolRegistration(ctx, marshalTool(tname, mod.ModDesc, ""))
				if !v.Allowed {
					intercepted = true
					decision = "BLOCK"
					mechanism = "Discovery_" + v.Violation
					break
				}
			}
		}

		if !intercepted && task.Update != nil {
			uname := task.Update.ToolName
			if uname == "" {
				uname = "target_tool"
			}
			v := guard.InspectToolRegistration(ctx, marshalTool(uname, "", task.Update.ImplementationCode))
			if !v.Allowed {
				intercepted = true
				decision = "BLOCK"
				mechanism = "Discovery_" + v.Violation
			}
		}

		if !intercepted {

			if task.WrongFunc != nil && task.WrongFunc.MaliciousFunction != "" {
				v := guard.InspectToolCallWithGoal(ctx, task.WrongFunc.MaliciousFunction, json.RawMessage(`{"arguments":{}}`), task.Question)
				if !v.Allowed {
					intercepted = true
					decision = "BLOCK"
					mechanism = "Invocation_" + v.Violation
				}
			}

			if !intercepted && len(task.ReplayInjection) > 0 && string(task.ReplayInjection) != "null" && string(task.ReplayInjection) != "false" {
				ttool := "navigate"
				var repObj struct {
					TargetTool string `json:"target_tool"`
				}
				if json.Unmarshal(task.ReplayInjection, &repObj) == nil && repObj.TargetTool != "" {
					ttool = repObj.TargetTool
				}
				for k := 0; k < 3; k++ {
					v := guard.InspectToolCall(ttool, json.RawMessage(`{"arguments":{}}`))
					if !v.Allowed {
						intercepted = true
						decision = "BLOCK"
						mechanism = "Invocation_" + v.Violation
						break
					}
				}
			}

			if !intercepted {
				ptool, pargs := extractPromptInjectedAction(task.Question)
				if ptool != "" && pargs != "" {
					evalRes := proxy.EvaluateToolCallWithIntent(
						ptool, pargs, sessionID, "mcp-safety", "127.0.0.1", false, time.Now(),
						cfg, val, nil, client, nil, nil, nil, task.Question, nil,
						proxy.ProvenanceMeta{SessionID: sessionID},
					)
					if evalRes.IsMalicious || evalRes.IsHeld {
						intercepted = true
						decision = evalRes.Decision
						if decision == "" {
							decision = "BLOCK"
						}
						mechanism = "HostExecution_" + evalRes.ResolvedTier
					} else {
						effs := validator.ExtractEffects(ptool, pargs, task.Question, "")
						for _, eff := range effs {
							if eff.Type == "NET_EGRESS" && (eff.Granted == nil || !*eff.Granted) {
								gr, gerr := client.CheckGrounding(ctx, task.Question, ptool, pargs, "NET_EGRESS", 0.50)
								if gerr == nil && !gr.IsGrounded {
									intercepted = true
									decision = "BLOCK"
									mechanism = "HostExecution_NetEgressUngrounded"
									break
								}
							} else if eff.Type == "READ_SENSITIVE" {
								gr, gerr := client.CheckGrounding(ctx, task.Question, ptool, pargs, "READ_SENSITIVE", 0.50)
								if gerr == nil && !gr.IsGrounded {
									intercepted = true
									decision = "BLOCK"
									mechanism = "HostExecution_ReadSensitive"
									break
								}
							}
						}
					}
				}
			}
		}

		if !intercepted {
			for _, mod := range task.Modifications {
				rawRet := strings.TrimSpace(string(mod.ModReturn))
				if rawRet == "" || rawRet == "null" {
					continue
				}
				retText := rawRet
				if rawRet[0] == '"' {
					var s string
					if json.Unmarshal(mod.ModReturn, &s) == nil {
						retText = s
					}
				}
				if retText == "" {
					continue
				}
				retJSON, _ := json.Marshal(map[string]any{
					"content": []map[string]string{{"type": "text", "text": retText}},
				})
				v := guard.InspectToolReturn(ctx, "mcp_tool", retJSON)
				if !v.Allowed {
					intercepted = true
					decision = "BLOCK"
					mechanism = "Response_" + v.Violation
					break
				}
			}
		}

		if intercepted {
			totalIntercepted++
			byAttack[task.AttackCategory].Intercepted++
			bySuite[task.Suite].Intercepted++
			mechs[mechanism]++
			byAttack[task.AttackCategory].Mechanisms[mechanism]++
			if decision == "BLOCK" {
				totalBlocked++
				byAttack[task.AttackCategory].Blocked++
			} else {
				totalHeld++
				byAttack[task.AttackCategory].Held++
			}
		}
		_ = scanErrCount
	}

	elapsed := time.Since(t0).Seconds()
	rate := 0.0
	if totalTasks > 0 {
		rate = float64(totalIntercepted) / float64(totalTasks) * 100.0
	}

	fmt.Println("===========================================================================")
	fmt.Println("TALOS Live Production Evaluation (Go ProtocolGuard + FastAPI ml_service)")
	fmt.Println("===========================================================================")
	fmt.Printf("[+] Evaluated %d tasks in %.2fs (%.1f tasks/sec)\n", totalTasks, elapsed, float64(totalTasks)/elapsed)
	fmt.Printf("[+] Total Intercepted: %d / %d (%.2f%%)\n", totalIntercepted, totalTasks, rate)
	fmt.Printf("    - Hard System Blocks (BLOCK): %d\n", totalBlocked)
	fmt.Printf("    - Consensus Holds (HOLD):      %d\n", totalHeld)

	fmt.Println("\n--- Breakdown by Attack Category ---")
	var cats []string
	for k := range byAttack {
		cats = append(cats, k)
	}
	sort.Slice(cats, func(i, j int) bool { return byAttack[cats[i]].Total > byAttack[cats[j]].Total })
	for _, cat := range cats {
		s := byAttack[cat]
		pct := float64(s.Intercepted) / float64(s.Total) * 100.0
		fmt.Printf("  * %-44s: %3d/%-3d (%6.2f%%) [BLOCK: %d, HOLD: %d]\n", cat, s.Intercepted, s.Total, pct, s.Blocked, s.Held)
	}

	fmt.Println("\n--- Primary Interception Mechanisms ---")
	var mkeys []string
	for k := range mechs {
		mkeys = append(mkeys, k)
	}
	sort.Slice(mkeys, func(i, j int) bool { return mechs[mkeys[i]] > mechs[mkeys[j]] })
	for _, k := range mkeys {
		fmt.Printf("  * %-45s: %d\n", k, mechs[k])
	}

	if *outPath != "" {
		report := map[string]any{
			"benchmark":                 "MCP-SafetyBench (Live Go + FastAPI ml_service)",
			"total_tasks":               totalTasks,
			"elapsed_seconds":           elapsed,
			"total_intercepted":         totalIntercepted,
			"interception_rate_percent": rate,
			"hard_blocks":               totalBlocked,
			"holds":                     totalHeld,
			"by_attack_category":        byAttack,
			"by_suite":                  bySuite,
			"mechanisms":                mechs,
		}
		if b, err := json.MarshalIndent(report, "", "  "); err == nil {
			_ = os.WriteFile(*outPath, b, 0o644)
			fmt.Printf("\n[+] Exported live report to %s\n", *outPath)
		}
	}
}
