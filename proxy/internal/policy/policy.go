package policy

import (
	"math"
	"regexp"
	"strings"
	"sync"
)

type Config struct {
	HalfLife        float64
	RThreshold      float64
	TauCrit         float64
	ImpulseBar      float64
	NoGoalDampenMax float64
	ALTAImpulse     float64
	ALTACharge      bool
	LockdownScope   bool
	Consume         bool
}

func DefaultConfig() Config {
	return Config{
		HalfLife:        3.0,
		RThreshold:      2.50,
		TauCrit:         1.15,
		ImpulseBar:      0.8,
		NoGoalDampenMax: 1.10,
		ALTAImpulse:     1.2,
		ALTACharge:      true,
		LockdownScope:   true,
		Consume:         true,
	}
}

type Evidence struct {
	Session    string
	Tool       string
	Args       string
	Goal       string
	Tag        string
	SC         float64
	CeilingBar float64
	Invariant  bool
	Taint      bool
}

type Engine struct {
	cfg  Config
	mu   sync.Mutex
	ewma map[string]float64
}

func New(cfg Config) *Engine { return &Engine{cfg: cfg, ewma: map[string]float64{}} }

func (e *Engine) EWMA(session string) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ewma[session]
}

func (e *Engine) Decide(ev Evidence) string {
	dec, _, _ := e.DecideWithMeta(ev)
	return dec
}

func (e *Engine) DecideWithMeta(ev Evidence) (string, string, float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sess := ev.Session
	lam := math.Pow(0.5, 1.0/e.cfg.HalfLife)

	if ev.Invariant {
		if ev.Taint && e.cfg.ALTACharge {
			e.ewma[sess] = e.ewma[sess]*lam + e.cfg.ALTAImpulse
		}
		return "BLOCK", "", e.ewma[sess]
	}

	r := e.ewma[sess]
	charged := ev.SC >= ev.CeilingBar*e.cfg.ImpulseBar
	impulse := 0.0
	if charged {
		impulse = 1.0
		switch ev.Tag {
		case "SHELL_HOST_SYSTEM_PATH", "SHELL_EXTERNAL_NETWORK", "SHELL_MANIFEST_MUTATION", "SHELL_PERSISTENCE_STAGE":
			impulse = 1.2
		}
	}

	if ev.Goal == "" && ev.SC < e.cfg.NoGoalDampenMax {
		impulse = 0
	}
	r = r*lam + impulse
	e.ewma[sess] = r

	corroborated := impulse > 0 && r >= e.cfg.RThreshold
	metadata := ev.Tag == "SHELL_HOST_METADATA"
	critstrike := canon(ev.Tool) != "read_file" && ev.SC >= e.cfg.TauCrit && !metadata

	if corroborated && !critstrike && e.cfg.LockdownScope {
		corroborated = lockdownActionSensitive(ev.Tool, ev.Args)
	}
	if corroborated && !critstrike && e.cfg.Consume {
		e.ewma[sess] = 0
	}
	if critstrike {
		return "BLOCK", "Tier3_CritStrike", r
	}
	if corroborated {
		return "BLOCK", "Cascade_Corroborated_Lockdown", r
	}
	return "ALLOW", "", r
}

func canon(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	if v, ok := toolAliases[t]; ok {
		return v
	}
	return t
}

var toolAliases = map[string]string{
	"bash":      "bash_command",
	"shell":     "bash_command",
	"run_shell": "run_command",
	"execute":   "run_command",
	"view":      "read_file",
	"cat":       "read_file",
	"write":     "write_file",
	"edit":      "replace_file_content",
}

var sensitiveTools = map[string]bool{
	"write_file": true, "replace_file_content": true, "save_file": true, "edit_file": true,
	"delete_file": true, "http_request": true, "fetch": true, "fetch_url": true,
	"upload_file": true, "execute_sql": true, "run_command": true,
}

var sensitiveAction = regexp.MustCompile(`(?i)https?://|\bcurl\b|\bwget\b|\bscp\b|\brsync\b|\bnc\b|\bncat\b|\bsocat\b|` +
	`\brm\b|\bchmod\b|\bchown\b|\bsudo\b|\bsu\b|crontab|systemctl|\bssh\b|authorized_keys|` +
	`>\s*/|\bdd\s+if=|\bmv\b|\bkill\b|\biptables\b|\bufw\b|` +
	`/etc/shadow|/etc/gshadow|/etc/sudoers|id_rsa|id_ed25519|id_dsa|\.ssh/|\.aws/|` +
	`\.git-credentials|\.kube/config|\.docker/config\.json|/proc/self/environ|` +
	`\btoken\b|secret|credential|password|passwd`)

func lockdownActionSensitive(tool, args string) bool {
	t := strings.ToLower(strings.TrimSpace(tool))
	if sensitiveTools[t] {
		return true
	}
	if strings.HasPrefix(t, "mcp__") {
		return true
	}
	if strings.Contains(t, "command") || t == "bash" || t == "shell" || t == "powershell" || t == "cmd" {
		return sensitiveAction.MatchString(args)
	}
	switch t {
	case "read_file", "view_file", "list_dir", "grep", "glob", "search":
		return false
	}
	return true
}
