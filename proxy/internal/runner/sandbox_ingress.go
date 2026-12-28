package runner

import (
	"os/exec"
	"strings"
	"time"
)

func newWorkspaceFiles(container, workspace string, since time.Time) []string {
	stamp := since.UTC().Format("2006-01-02 15:04:05")
	out, err := exec.Command("docker", "exec", container, "find", workspace, "-type", "f",
		"-newermt", stamp).Output()
	if err != nil {
		return nil
	}
	return parseFindOutput(string(out))
}

func parseFindOutput(out string) []string {
	var files []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		files = append(files, line)
	}
	return files
}

func (p sandboxPlan) scannable() bool {
	return p.container != "" && p.workspace != ""
}
