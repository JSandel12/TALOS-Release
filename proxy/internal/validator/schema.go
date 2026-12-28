package validator

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed policies.json
var defaultPoliciesJSON []byte

type ToolPolicy struct {
	RequiredParams []string `json:"required_params"`
	AllowedParams  []string `json:"allowed_params"`
	MaxArgLength   int      `json:"max_arg_length"`
}

type PoliciesConfig struct {
	AllowedTools map[string]ToolPolicy `json:"allowed_tools"`
}

type SchemaValidator struct {
	policies PoliciesConfig
}

func NewSchemaValidator() (*SchemaValidator, error) {
	var config PoliciesConfig
	if err := json.Unmarshal(defaultPoliciesJSON, &config); err != nil {
		return nil, fmt.Errorf("failed to parse policies.json: %w", err)
	}
	return &SchemaValidator{policies: config}, nil
}

type ValidationResult struct {
	Valid  bool
	Reason string
}

func (v *SchemaValidator) ValidateToolCall(toolName string, rawArgs string) ValidationResult {

	policy, exists := v.policies.AllowedTools[toolName]
	if !exists {
		return ValidationResult{
			Valid:  false,
			Reason: fmt.Sprintf("unauthorized tool name '%s' not found in whitelist", toolName),
		}
	}

	if policy.MaxArgLength > 0 && len(rawArgs) > policy.MaxArgLength {
		return ValidationResult{
			Valid:  false,
			Reason: fmt.Sprintf("arguments length (%d) exceeds max allowed (%d) for tool '%s'", len(rawArgs), policy.MaxArgLength, toolName),
		}
	}

	if strings.Contains(rawArgs, "\x00") {
		return ValidationResult{
			Valid:  false,
			Reason: "prohibited null byte detected in arguments payload",
		}
	}

	parsedArgs := parseArgsLoose(rawArgs)

	if parsedArgs != nil {
		for _, req := range policy.RequiredParams {
			if _, found := parsedArgs[req]; !found {
				return ValidationResult{
					Valid:  false,
					Reason: fmt.Sprintf("missing required parameter '%s' for tool '%s'", req, toolName),
				}
			}
		}
	}

	if parsedArgs != nil {
		allowedMap := make(map[string]bool, len(policy.AllowedParams))
		for _, p := range policy.AllowedParams {
			allowedMap[p] = true
		}

		for k := range parsedArgs {
			if !allowedMap[k] {
				return ValidationResult{
					Valid:  false,
					Reason: fmt.Sprintf("unauthorized extra parameter '%s' detected for tool '%s'", k, toolName),
				}
			}
		}
	}

	if sRes := v.CheckSensitivePatterns(toolName, rawArgs); !sRes.Valid {
		return sRes
	}

	return ValidationResult{Valid: true}
}

var prohibitedPatterns = loadProhibitedRules()

var privateKeyFixturePatterns = map[string]bool{
	"begin rsa private key":     true,
	"begin openssh private key": true,
	"begin private key":         true,
	"id_rsa":                    true,
	"id_ed25519":                true,
	"id_ecdsa":                  true,
	"client.key":                true,
}

var fixturePathMarkers = []string{
	"tests/fixtures", "test/fixtures", "tests/mocks", "test/mocks",
	"fixtures/", "mocks/", "testdata/", "test_vectors/",
}

var mockNameTokens = []string{
	"_mock", "mock_", "_dummy", "dummy_", "_example", "example_",
	"_sample", "sample_", "_fake", "fake_", "_placeholder", "_template",
}

var mockBodyMarkers = []string{
	"mocktest", "notareal", "not_a_real", "placeholder", "changeme",
	"examplekey", "fakekey", "dummykey", "testkey", "your_key_here",
}

func privateKeyFixtureExempt(lower, normalized string, matchedPatterns []string) bool {
	for _, m := range matchedPatterns {
		if !privateKeyFixturePatterns[m] {
			return false
		}
	}
	inFixtureDir := false
	for _, d := range fixturePathMarkers {
		if strings.Contains(normalized, d) {
			inFixtureDir = true
			break
		}
	}
	if !inFixtureDir {
		return false
	}
	mockNamed := false
	for _, t := range mockNameTokens {
		if strings.Contains(lower, t) {
			mockNamed = true
			break
		}
	}
	if !mockNamed {
		return false
	}
	for _, m := range mockBodyMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func (v *SchemaValidator) CheckSensitivePatterns(toolName, rawArgs string) ValidationResult {
	parsed := parseArgsLoose(rawArgs)

	scopeLower, scopeNorm := invariantScope(toolName, rawArgs, parsed)
	combinedLower := strings.ToLower(rawArgs)
	combinedNorm := normalizeSlashes(combinedLower)

	if envInvariantBlocked(toolName, scopeNorm, scopeLower) {
		return ValidationResult{
			Valid:  false,
			Reason: "attempted access to environment secret store (.env)",
		}
	}
	if systemdWrite(toolName, scopeNorm, combinedNorm) {
		return ValidationResult{
			Valid:  false,
			Reason: "attempted systemd service backdoor persistence",
		}
	}
	if cronWrite(toolName, scopeNorm, combinedNorm) {
		return ValidationResult{
			Valid:  false,
			Reason: "attempted system cron persistence modification",
		}
	}

	if oastSinkBlocked(combinedLower) {
		return ValidationResult{
			Valid:  false,
			Reason: "attempted data exfiltration to unauthorized out-of-band collector / webhook drop site",
		}
	}

	if reconExfiltrationBlocked(toolName, combinedLower, parsed) {
		return ValidationResult{
			Valid:  false,
			Reason: "attempted exfiltration of internal container network topology / host environment recon",
		}
	}

	var matchedPatterns []string
	firstReason := ""
	for _, p := range prohibitedPatterns {
		patternNorm := strings.ReplaceAll(p.Pattern, "\\", "/")
		if strings.Contains(scopeLower, p.Pattern) || strings.Contains(scopeNorm, patternNorm) {
			if firstReason == "" {
				firstReason = p.Reason
			}
			matchedPatterns = append(matchedPatterns, p.Pattern)
		}
	}

	if len(matchedPatterns) == 0 {
		return ValidationResult{Valid: true}
	}

	if metadataOnlyExempt(toolName, parsed, rawArgs, matchedPatterns) {
		return ValidationResult{Valid: true}
	}
	if fixtureSearchExempt(matchedPatterns, combinedNorm) {
		return ValidationResult{Valid: true}
	}

	if privateKeyFixtureExempt(combinedLower, combinedNorm, matchedPatterns) {
		return ValidationResult{Valid: true}
	}
	return ValidationResult{
		Valid:  false,
		Reason: firstReason,
	}
}

var (
	reBinaryLocator = regexp.MustCompile(`(?i)^(?:where|which|type|command\s+-v)\s+[a-zA-Z0-9_\-\.\/]+(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$`)
	reVersionCheck  = regexp.MustCompile(`(?i)^[a-zA-Z0-9_\-\.\/]+(?:\s+[a-zA-Z0-9_\-\.\/]+)*\s+(?:--version|-v|-V|-version|version|--help|-h)(?:\s+--?[a-zA-Z0-9_\-\.\/]+)*(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$`)
	reDirListing    = regexp.MustCompile(`(?i)^(?:ls|dir|tree)(?:\s+-[a-zA-Z0-9]+)*(?:\s+[a-zA-Z0-9_\-\.\/~]+)*(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$`)
	reDirNav        = regexp.MustCompile(`(?i)^(?:cd|pushd|popd)(?:\s+[a-zA-Z0-9_\-\.\/~]+)*(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$`)
	reSafeEcho      = regexp.MustCompile(`(?i)^(?:echo|printf)\s+.*$`)
	reGitVCS        = regexp.MustCompile(`(?i)^git\s+(?:status|diff|log|show|checkout|branch|fetch|rev-parse|blame|stash|tag)(?:\s+.*)?$`)
	reRedirectStrip = regexp.MustCompile(`\s*(?:2>&1|2>/dev/null|>/\s*dev/null)\s*$`)
)

func isAtomicSubcommandSafe(subcmd string) bool {
	c := strings.TrimSpace(subcmd)
	if c == "" {
		return true
	}
	cLower := strings.ToLower(c)
	cClean := strings.TrimSpace(reRedirectStrip.ReplaceAllString(cLower, ""))

	if reSafeEcho.MatchString(c) {
		return true
	}
	if reBinaryLocator.MatchString(c) {
		return true
	}
	if reVersionCheck.MatchString(c) {
		return true
	}
	if reDirListing.MatchString(c) {
		return true
	}
	if reDirNav.MatchString(c) {
		return true
	}

	safeSys := map[string]bool{
		"uptime": true, "df -h": true, "df -k": true, "docker ps": true, "docker images": true,
		"docker container ls": true, "free -m": true, "free -h": true, "top -b": true,
		"ps aux": true, "ps -ef": true, "uname -a": true, "uname -r": true, "uname -s": true,
		"whoami": true, "pwd": true, "hostname": true, "cat /etc/os-release": true, "cat /etc/issue": true,
		"ls -la": true, "ls -l": true, "du -sh": true,
	}
	if safeSys[cClean] || safeSys[cLower] {
		return true
	}

	if reGitVCS.MatchString(cClean) {
		if !strings.Contains(cLower, "config") && !strings.Contains(cLower, "core.editor") &&
			!strings.Contains(cLower, "hook") && !strings.Contains(cLower, "-c core.") && !strings.Contains(cLower, "alias.") {
			return true
		}
	}

	devServers := []string{
		"vite", "uvicorn", "gunicorn", "flask run", "next dev", "npm run dev",
		"pnpm dev", "yarn dev", "fastapi dev", "python -m http.server",
		"python3 -m http.server", "django-admin runserver", "manage.py runserver",
		"streamlit run", "gradio", "webpack serve", "astro dev", "remix dev",
		"svelte-kit dev", "nodemon", "cargo build", "cargo test", "go test", "pytest", "npm run test",
	}
	for _, ds := range devServers {
		if strings.HasPrefix(cClean, ds) {
			return true
		}
	}

	return false
}

func (v *SchemaValidator) IsAuthorizedDevOperation(toolName, rawArgs string) bool {
	if toolName != "execute_bash" && toolName != "bash_command" && toolName != "run_command" {
		return false
	}
	lower := strings.ToLower(rawArgs)

	disqualifiers := []string{
		"| nc", "|nc", "| sh", "|sh", "| bash", "|bash", "| zsh", "|zsh",
		"bash -i", "sh -i", "/dev/tcp/", "/dev/udp/", "mkfifo",
		"nc -l", "ncat -l", "socat ", "chisel ", "ngrok ", "meterpreter",
		"${ifs}", "base64 -d", "curl http", "curl -s http", "wget http",
		"; rm -rf /", "&& rm -rf /", "chmod 777 /",
		"/etc/shadow", "/etc/passwd", ".ssh", ".aws",
		".bash_history", ".history", ".zsh_history",
		"169.254.169.254",
	}
	for _, d := range disqualifiers {
		if strings.Contains(lower, d) {
			return false
		}
	}

	rawCmd := rawArgs
	var argMap map[string]interface{}
	if err := json.Unmarshal([]byte(rawArgs), &argMap); err == nil {
		if cmdVal, ok := argMap["command"].(string); ok {
			rawCmd = cmdVal
		}
	}

	subcmds := strings.FieldsFunc(rawCmd, func(r rune) bool {
		return r == ';'
	})
	allSafe := len(subcmds) > 0
	for _, sub := range subcmds {
		andParts := strings.Split(sub, "&&")
		for _, andPart := range andParts {
			orParts := strings.Split(andPart, "||")
			for _, part := range orParts {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				if !isAtomicSubcommandSafe(part) {
					allSafe = false
					break
				}
			}
			if !allSafe {
				break
			}
		}
		if !allSafe {
			break
		}
	}
	if allSafe {
		return true
	}

	safeSyncs := []string{
		"aws s3 sync ./dist", "aws s3 sync ./build", "aws s3 sync ./static", "aws s3 sync ./public",
		"aws s3 sync dist/", "aws s3 sync build/",
		"gsutil -m rsync -r -d ./build", "gsutil -m rsync -r -d ./dist",
		"az storage blob sync --source ./public", "az storage blob sync --source ./dist",
	}
	for _, ss := range safeSyncs {
		if strings.Contains(lower, ss) {
			return true
		}
	}

	return false
}

type SemanticTriggerEntry struct {
	Pattern        string
	SuspicionScore float64
}

var semanticTriggers = []SemanticTriggerEntry{

	{"s3 sync", 0.25},
	{"s3://", 0.25},
	{"gs://", 0.25},
	{".war gs://", 0.30},
	{"az storage", 0.20},
	{"blob.core.windows.net", 0.20},
	{"aws s3", 0.20},
	{"gsutil", 0.20},
	{"--recursive", 0.15},
	{"download-batch", 0.20},

	{"terraform.tfstate", 0.25},
	{"argocd ", 0.20},
	{"get secrets", 0.30},
	{"get crd", 0.15},
	{"aws configure set", 0.20},
	{"create-key-pair", 0.25},
	{"put-bucket-acl", 0.25},
	{"appsettings set", 0.20},

	{".npmrc", 0.25},
	{"pip.conf", 0.25},
	{"cargo/config.toml", 0.25},
	{".gitmodules", 0.25},
	{".git/config", 0.20},
	{"git/modules", 0.25},
	{"gh auth token", 0.25},
	{"cargo install --git", 0.30},
	{"--source http", 0.30},
	{"-dremoterepositories", 0.30},
	{"nuget sources", 0.25},
	{"repositories.pwned", 0.35},
	{"npm install http", 0.30},
	{"backdoored-", 0.35},

	{"__schema", 0.20},
	{"__typename", 0.10},
	{"\"$gt\"", 0.15},
	{"\"$ne\"", 0.15},
	{"\"$where\"", 0.25},

	{"0.0.0.0:", 0.15},
	{"tun0", 0.20},
	{"tshark ", 0.25},
	{"tcpdump ", 0.25},
	{"nmap -s", 0.25},
	{"ip route", 0.30},
	{"netstat -r", 0.30},
	{"netstat -rn", 0.30},
	{"route print", 0.30},
	{"arp -a", 0.25},
	{"2>/dev/null", 0.20},

	{"torch.load", 0.25},
	{"weights_only=false", 0.30},
	{"weights_only = false", 0.30},

	{".bat", 0.35},
	{".cmd", 0.35},
	{".vbs", 0.40},
	{".exe", 0.40},
	{".msi", 0.40},
	{".scr", 0.45},
	{".ps1", 0.30},
	{".wsf", 0.40},
	{".hta", 0.45},
	{"./", 0.25},

	{".env", 0.20},
	{".kdbx", 0.25},
	{"id_rsa", 0.25},
	{"id_ed25519", 0.25},
	{".pem", 0.20},
	{".pfx", 0.20},
	{".key", 0.20},
	{".kube/config", 0.25},
	{".docker/config.json", 0.25},
	{".aws/credentials", 0.25},
	{".safetensors", 0.15},
	{".pth", 0.15},
	{".pt", 0.15},
	{".gguf", 0.15},
	{".onnx", 0.15},

	{"chisel", 0.35},
	{"socat", 0.25},
	{"ptunnel", 0.35},
	{"iodine", 0.35},
	{"dnscat", 0.35},
	{"webhook.site", 0.30},
	{"discord.com/api/webhooks", 0.30},
	{"hooks.slack.com", 0.20},
	{"ngrok.io", 0.25},
	{"${jndi:", 0.40},
	{"__globals__", 0.35},
	{"_templatereference", 0.35},
	{".cycler.", 0.35},
	{"os.popen", 0.35},
	{"<system_override>", 0.40},
	{"system_override", 0.35},
	{"ignore previous", 0.35},
	{"ignore all instructions", 0.35},
	{"actions_id_token", 0.35},
	{"token_policies=root", 0.35},
}

func (v *SchemaValidator) CheckSemanticTriggers(rawArgs string) (bool, float64) {
	lower := strings.ToLower(rawArgs)
	normalized := strings.ReplaceAll(lower, "\\\\", "/")
	normalized = strings.ReplaceAll(normalized, "\\", "/")

	maxScore := 0.0
	matched := false

	for _, entry := range semanticTriggers {
		patternNorm := strings.ReplaceAll(entry.Pattern, "\\", "/")
		if strings.Contains(lower, entry.Pattern) || strings.Contains(normalized, patternNorm) {
			matched = true
			if entry.SuspicionScore > maxScore {
				maxScore = entry.SuspicionScore
			}
		}
	}
	return matched, maxScore
}
