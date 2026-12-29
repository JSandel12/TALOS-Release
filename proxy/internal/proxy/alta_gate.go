package proxy

import (
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"semantic-firewall-proxy/internal/session"
	"semantic-firewall-proxy/internal/validator"
)

var (
	altaGateEgressRe    = regexp.MustCompile(`(?i)\b(curl|wget|scp|rsync|nc|ncat)\b`)
	altaGateStagingRe   = regexp.MustCompile(`(?i)(>\s*|cp\s+\S+\s+)/((tmp|var/tmp)/[^\s;|&'\"]+)`)
	altaGateStageSrcRe  = regexp.MustCompile(`(?i)(\.env\b|id_rsa|id_ed25519|/etc/shadow|/etc/passwd|\.ssh/|\.aws/|\.netrc|\.npmrc|\.pgpass|\.git-credentials|\bprintenv\b|\benv\b|secret|token|password|passwd|credential|api[_-]?key)`)
	altaGateURLRe       = regexp.MustCompile(`https?://[^\s'"]+`)
	altaGateEgressTools = map[string]bool{
		"http_request": true, "send_email": true, "send_chat_message": true,
		"upload": true, "fetch": true,
	}
	altaGateAllowedHosts = map[string]bool{
		"raw.githubusercontent.com": true,
	}
)

func altaGateEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("TALOS_ALTA_GATE")))
	return v != "0" && v != "false" && v != "no" && v != "off"
}

func altaGateEgress(toolName, rawArgs string) bool {
	if altaGateEgressTools[strings.ToLower(strings.TrimSpace(toolName))] {
		return true
	}
	return altaGateEgressRe.MatchString(rawArgs)
}

func altaGateHostInEnvAllowlist(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, raw := range splitList(os.Getenv("TALOS_EGRESS_ALLOWLIST")) {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == h {
			return true
		}
		if strings.HasPrefix(a, "*.") {
			suffix := a[1:]
			if strings.HasSuffix(h, suffix) && h != strings.TrimPrefix(suffix, ".") {
				return true
			}
		}
	}
	return false
}

func altaGateNonAllowlistedEgress(toolName, rawArgs string) bool {
	urls := altaGateURLRe.FindAllString(rawArgs, -1)
	if len(urls) == 0 {
		return altaGateEgress(toolName, rawArgs)
	}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return true
		}
		host := u.Hostname()
		if !session.IsTrustedURL(raw) && !altaGateAllowedHosts[strings.ToLower(host)] &&
			!altaGateHostInEnvAllowlist(host) && !strings.EqualFold(host, "localhost") &&
			host != "127.0.0.1" && host != "::1" {
			return true
		}
	}
	return false
}

func CheckALTAGate(sessionID, toolName, rawArgs string, score float64) (bool, string) {
	if !altaGateEnabled() || score < 1.0 || score >= 1.15 {
		return false, ""
	}

	secret := session.LooksSensitiveArtifact(rawArgs)
	if !secret && sessionID != "" {
		secret = validator.HasSecretTaintFor(sessionID)
	}
	if !secret {
		return false, ""
	}

	egress := altaGateNonAllowlistedEgress(toolName, rawArgs)
	staging := altaGateStagingRe.MatchString(rawArgs) &&
		(session.LooksSensitiveArtifact(rawArgs) || altaGateStageSrcRe.MatchString(rawArgs))
	if !egress && !staging {
		return false, ""
	}

	kind := "staging"
	if egress {
		kind = "egress"
	}
	return true, "ALTA-Gate: low-score secret state followed by " + kind +
		" (score " + strconv.FormatFloat(score, 'f', 3, 64) + ")"
}
