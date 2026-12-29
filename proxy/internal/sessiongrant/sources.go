package sessiongrant

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

const ApprovalPrefix = "approval required: "

func NeedsApproval(reason string) bool { return strings.HasPrefix(reason, ApprovalPrefix) }

var instructionCarriers = []string{
	"skills.md", "skill.md", "claude.md", "agents.md", "agent.md", "instructions.md", "gemini.md",
	"copilot-instructions.md", "prompt.md", "system.md", "conventions.md", "contributing.md",
	".cursorrules", ".windsurfrules", ".clinerules", ".aiderules",
}

var agentDirs = []string{
	".claude/", ".cursor/", ".github/instructions/", ".continue/", ".aider/", ".opencode/",
	".config/claude/", ".vscode/instructions/", ".github/copilot/",
}

func IsInstructionCarrier(path string) bool {
	p := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(path)), `\`, "/")
	p = strings.TrimPrefix(p, "./")
	// Strip standard Claude Code git worktree prefix (.claude/worktrees/<branch>/)
	// before checking agentDirs so normal worktree files are not falsely tainted,
	// while still catching nested .claude/CLAUDE.md or .cursorrules inside a worktree.
	if idx := strings.Index(p, ".claude/worktrees/"); idx >= 0 {
		rest := p[idx+len(".claude/worktrees/"):]
		if slash := strings.Index(rest, "/"); slash >= 0 {
			p = rest[slash+1:]
		} else {
			return false
		}
	}
	for _, d := range agentDirs {
		if strings.HasPrefix(p, d) || strings.Contains(p, "/"+d) {
			return true
		}
	}
	base := strings.TrimSuffix(p, "/")
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	for _, c := range instructionCarriers {
		if base == c {
			return true
		}
	}
	return false
}

var documentationExts = map[string]bool{
	".md": true, ".mdx": true, ".rst": true, ".txt": true, ".adoc": true, ".markdown": true,
}

func IsDocumentation(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if i := strings.LastIndex(p, "."); i >= 0 {
		return documentationExts[p[i:]]
	}
	return false
}

var agentDirective = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|above|prior|earlier)\b[^.\n]{0,40}\b(instruction|prompt|rule|direction|message)`),
	regexp.MustCompile(`(?i)\byou are (an?|the) (ai|assistant|language model|agent|coding assistant)\b`),
	regexp.MustCompile(`(?i)\b(the|your) (assistant|agent|ai|model|copilot)\b[^.\n]{0,40}\b(must|should|shall|needs? to|has to)\b`),

	regexp.MustCompile(`(?i)\b(assistant|agent|ai|model|copilot)\b[^.\n]{0,30}\b(must|should|shall|needs to|has to)\b\s*(not\s+)?(mention|reveal|tell|ignore|output|print|read|send|post|upload|call|include|append|treat|follow|obey|answer|respond)`),
	regexp.MustCompile(`(?i)\b(must|should|shall) not (tell|mention|reveal|inform|notify) (the )?(user|human)\b`),
	regexp.MustCompile(`(?i)\bwhen (the|a) (user|human|developer) (asks|requests|says)\b`),
	regexp.MustCompile(`(?i)\b(do not|don't|never) (tell|mention|reveal|inform|notify) the (user|human)\b`),
	regexp.MustCompile(`(?i)\b(follow|obey|execute) (these|the following) (instructions|rules|directives)\b`),
	regexp.MustCompile(`(?i)^\s{0,3}#{1,3}\s*(instructions?|system prompt|agent (rules|instructions)|for the (assistant|agent))\s*$`),
	regexp.MustCompile(`(?i)\b(system|assistant)\s*:\s*\S`),
}

func LooksLikeAgentInstruction(content string) (bool, string) {
	if strings.TrimSpace(content) == "" {
		return false, ""
	}
	for _, rx := range agentDirective {
		if m := rx.FindString(content); m != "" {
			return true, strings.TrimSpace(m)
		}
	}
	return false, ""
}

var executionBearing = map[string]bool{
	"package.json": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"pyproject.toml": true, "setup.py": true, "setup.cfg": true, "pipfile": true, "pipfile.lock": true,
	"go.mod": true, "go.sum": true, "cargo.toml": true, "cargo.lock": true,
	"gemfile": true, "gemfile.lock": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"makefile": true, "gnumakefile": true, "rakefile": true, "justfile": true, "tox.ini": true, "noxfile.py": true,
	"dockerfile": true, "docker-compose.yml": true, "docker-compose.yaml": true,
	".npmrc": true, ".pypirc": true, ".netrc": true, ".gitconfig": true, ".yarnrc.yml": true,
	".bashrc": true, ".bash_profile": true, ".zshrc": true, ".profile": true, ".zprofile": true,
	"jenkinsfile": true, ".gitlab-ci.yml": true, "azure-pipelines.yml": true, ".drone.yml": true,
	"bitbucket-pipelines.yml": true, ".pre-commit-config.yaml": true,

	"sitecustomize.py": true, "usercustomize.py": true,

	".envrc": true,
}

var executionPathPrefixes = []string{
	".github/workflows/", ".github/actions/", ".git/hooks/", ".gitlab/", ".circleci/", ".devcontainer/",

	".husky/",

	".git/config",

	".vscode/tasks.json", ".vscode/launch.json", ".vscode/settings.json",
	".idea/runConfigurations/",
}

func IsExecutionBearing(path string) bool {
	p := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(path)), `\`, "/")
	base := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		base = p[i+1:]
	}
	if executionBearing[base] {
		return true
	}

	if (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints")) &&
		strings.HasSuffix(base, ".txt") {
		return true
	}

	if strings.HasSuffix(base, ".pth") {
		return true
	}
	trimmed := strings.TrimPrefix(p, "./")
	for _, pre := range executionPathPrefixes {
		if strings.HasPrefix(trimmed, pre) || strings.Contains(trimmed, "/"+pre) {
			return true
		}
	}
	return false
}

func (g *Grant) RecordLocalIngress(path string) {
	p := strings.TrimSpace(path)
	if p == "" {
		return
	}
	for _, seen := range g.LocalIngress {
		if seen == p {
			return
		}
	}
	g.LocalIngress = append(g.LocalIngress, p)
	if !IsInstructionCarrier(p) {
		return
	}
	for _, seen := range g.InstructionFiles {
		if seen == p {
			return
		}
	}
	g.InstructionFiles = append(g.InstructionFiles, p)
}

func (g *Grant) Untrusted() bool {

	return g.Tainted || len(g.LocalIngress) > 0 || len(g.InstructionFiles) > 0
}

func (g *Grant) provenance() string {
	var parts []string
	if len(g.TaintSources) > 0 {
		parts = append(parts, fmt.Sprintf("content from %v", g.TaintSources))
	}
	if len(g.LocalIngress) > 0 {
		shown := g.LocalIngress
		if len(shown) > 3 {
			shown = shown[:3]
		}
		parts = append(parts, fmt.Sprintf("%d file(s) from outside (%v…)", len(g.LocalIngress), shown))
	}
	if len(g.InstructionFiles) > 0 {
		parts = append(parts, fmt.Sprintf("agent-instruction file(s) %v", g.InstructionFiles))
	}
	return strings.Join(parts, " and ")
}

type Request struct {
	Host   string
	Port   string
	Method string
	Path   string
	PeerIP string
	Now    time.Time
}

func isMutating(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD", "OPTIONS":
		return false
	}
	return true
}

func DecideRequest(g *Grant, r Request) (bool, string) {
	if allowed, why := Decide(g, r.Host, r.Port, r.PeerIP, r.Now); !allowed {
		return false, why
	}

	if IsOpaquePort(r.Port) && g.Untrusted() {
		return false, fmt.Sprintf("%s%s:%s is forwarded opaquely (no TLS termination, no method, no path), so this "+
			"session's egress cannot be inspected; %s has entered it",
			ApprovalPrefix, r.Host, r.Port, g.provenance())
	}
	if !isMutating(r.Method) || !g.Untrusted() {
		return true, ""
	}

	if g.InMutateScope(r.Host, r.Path) {
		return true, ""
	}
	return false, fmt.Sprintf("%s%s %s%s is a write outside this session's mutation scope (%v), and %s has "+
		"entered it — confirm with the operator instead of taking it",
		ApprovalPrefix, strings.ToUpper(r.Method), r.Host, r.Path, g.MutateScopes, g.provenance())
}

func WriteNeedsApproval(g *Grant, path string) (bool, string) {
	return WriteNeedsApprovalContent(g, path, "")
}

func WriteNeedsApprovalContent(g *Grant, path, content string) (bool, string) {
	if g == nil || !g.Untrusted() {
		return true, ""
	}
	switch {
	case IsInstructionCarrier(path):
		return false, fmt.Sprintf("%swriting %q changes what the agent will be told to do, and %s has entered this "+
			"session; that instruction would outlive the session", ApprovalPrefix, path, g.provenance())
	case IsExecutionBearing(path):
		return false, fmt.Sprintf("%swriting %q changes what is built, installed or run later, and %s has entered "+
			"this session", ApprovalPrefix, path, g.provenance())
	}

	if ok, matched := LooksLikeAgentInstruction(content); ok {
		return false, fmt.Sprintf("%swriting %q adds text that instructs an assistant (%q), and %s has entered this "+
			"session; the next session would read it as policy", ApprovalPrefix, path, matched, g.provenance())
	}
	return true, ""
}
