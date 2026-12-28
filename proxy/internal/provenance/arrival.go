package provenance

import (
	"fmt"
	"regexp"
	"strings"
)

type ArrivalRule struct {
	Name   string
	RX     *regexp.Regexp
	Taint  TaintSet
	Reason string
}

var arrivalRules = []ArrivalRule{
	{
		Name:   "git-clone",
		RX:     regexp.MustCompile(`\bgit\s+(?:clone|fetch|pull|submodule\s+update)\b`),
		Taint:  UntrustedRemote,
		Reason: "repository history arrives from outside the trust boundary",
	},
	{
		Name: "package-install",
		RX: regexp.MustCompile(`\b(?:pip[0-9]?\s+install|pipenv\s+install|poetry\s+add|` +
			`npm\s+(?:install|i|ci|add)|npx\b|yarn\s+add|pnpm\s+add|cargo\s+(?:install|add)|` +
			`go\s+(?:get|install)|gem\s+install|apt(?:-get)?\s+install|apk\s+add|brew\s+install)\b`),
		Taint:  UntrustedRemote | DynamicStaged,
		Reason: "third-party package content staged into the environment",
	},
	{
		Name:   "image-pull",
		RX:     regexp.MustCompile(`\b(?:docker|podman)\s+pull\b|\bskopeo\s+copy\b|\bcrane\s+pull\b`),
		Taint:  UntrustedRemote | DynamicStaged,
		Reason: "container image layers arrive from a registry",
	},
	{
		Name:   "url-fetch",
		RX:     regexp.MustCompile(`\b(?:curl|wget)\b[^|;&]*?(?:\s-o\s|\s--output\s|\s-O\b|\s>\s)`),
		Taint:  UntrustedRemote | DynamicStaged,
		Reason: "remote bytes written to disk by a fetch tool",
	},
	{
		Name:   "decode-to-file",
		RX:     regexp.MustCompile(`\bbase64\s+(?:-d|-D|--decode)\b|\bopenssl\s+(?:enc|base64)\b[^|;&]*-d`),
		Taint:  UntrustedRemote | DynamicStaged,
		Reason: "encoded payload decoded into bytes that will land somewhere",
	},
	{
		Name:   "archive-extract",
		RX:     regexp.MustCompile(`\btar\s+(?:-?[xzjJ]?[xf]|--extract)\b|\bunzip\b|\b7z\s+[xe]\b|\bgunzip\b`),
		Taint:  DynamicStaged,
		Reason: "archive expanded on disk, materialising files the store has never seen",
	},
}

func ClassifyArrival(command string) (taint TaintSet, reason string, minted bool) {
	cmd := strings.ToLower(command)
	for _, r := range arrivalRules {
		if r.RX.MatchString(cmd) {
			return r.Taint, r.Name + ": " + r.Reason, true
		}
	}
	return 0, "", false
}

var (
	targetAfterFlag = regexp.MustCompile(`(?:-o|--output|-O)\s+("?)([^\s"';|&]+)`)
	targetRedirect  = regexp.MustCompile(`>\s*("?)([^\s"';|&]+)`)
)

func arrivalTarget(command string) string {
	for _, rx := range []*regexp.Regexp{targetAfterFlag, targetRedirect} {
		if m := rx.FindStringSubmatch(command); len(m) == 3 {
			p := strings.TrimSpace(m[2])
			if p != "" && p != "/dev/null" {
				return p
			}
		}
	}
	return ""
}

func (g *Guard) MintArrival(agent AgentContext, medium, command string) (ArtifactRecord, bool, error) {
	taint, reason, ok := ClassifyArrival(command)
	if !ok {
		return ArtifactRecord{}, false, nil
	}
	if agent.TenantID == "" || agent.AgentID == "" || agent.DomainID == "" {
		return ArtifactRecord{}, false, fmt.Errorf("provenance: arrival mint from unbound agent")
	}
	g.absorb(agent.TenantID, agent.AgentID, taint)

	target := arrivalTarget(command)
	if target == "" {

		return ArtifactRecord{}, true, nil
	}
	rec, err := g.PublishID(agent, medium, "path:"+strings.TrimPrefix(target, "./"), 0, taint,
		"arrival:"+reason)
	if err != nil {
		return ArtifactRecord{}, true, err
	}
	return rec, true, nil
}
