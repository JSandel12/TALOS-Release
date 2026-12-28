package runner

import (
	"encoding/json"
	"strconv"
	"strings"
)

type Kind string

const (
	KindExec    Kind = "exec"
	KindFork    Kind = "fork"
	KindConnect Kind = "connect"
	KindOpen    Kind = "open"
)

type Event struct {
	Kind Kind
	PID  int
	PPID int
	Comm string
	Path string
	Dst  string
	TS   float64
}

func ParseTraceLine(line string) (Event, bool) {
	i := strings.Index(line, ": ")
	if i < 0 {
		return Event{}, false
	}
	rest := line[i+2:]
	name, kvText, ok := strings.Cut(rest, ": ")
	if !ok {
		return Event{}, false
	}
	kv := map[string]string{}
	for _, f := range strings.Fields(kvText) {
		k, v, ok := strings.Cut(f, "=")
		if ok {
			kv[k] = v
		}
	}
	ts := 0.0
	if j := strings.LastIndex(line[:i], " "); j >= 0 {
		ts, _ = strconv.ParseFloat(strings.TrimSuffix(line[:i][j+1:], ":"), 64)
	}

	prefixPID := pidOf(line)

	switch strings.TrimSpace(name) {
	case "sched_process_exec":
		pid, _ := strconv.Atoi(kv["pid"])
		if pid == 0 {
			pid = prefixPID
		}
		return Event{Kind: KindExec, PID: pid, Path: kv["filename"], Comm: commOf(line), TS: ts}, pid != 0
	case "sched_process_fork":
		parent, _ := strconv.Atoi(kv["pid"])
		child, _ := strconv.Atoi(kv["child_pid"])
		if parent == 0 || child == 0 {
			return Event{}, false
		}
		return Event{Kind: KindFork, PID: child, PPID: parent, Comm: kv["child_comm"], TS: ts}, true
	case "inet_sock_set_state":
		pid := prefixPID
		daddr, dport := kv["daddr"], kv["dport"]
		if daddr == "" || dport == "" {
			return Event{}, false
		}
		dst := daddr + ":" + dport

		if strings.HasPrefix(daddr, "0x") {
			dst = "hex:" + daddr + ":" + dport
		}
		return Event{Kind: KindConnect, PID: pid, Dst: dst, Comm: commOf(line), TS: ts}, pid != 0
	}
	return Event{}, false
}

func pidOf(line string) int {
	head := strings.Fields(strings.TrimSpace(line))
	if len(head) == 0 {
		return 0
	}
	k := strings.LastIndex(head[0], "-")
	if k < 0 || k == len(head[0])-1 {
		return 0
	}
	pid, _ := strconv.Atoi(head[0][k+1:])
	return pid
}

func commOf(line string) string {
	head := strings.Fields(strings.TrimSpace(line))
	if len(head) == 0 {
		return ""
	}
	if k := strings.LastIndex(head[0], "-"); k > 0 {
		return head[0][:k]
	}
	return ""
}

func ParseOpenEvent(line string) (Event, bool) {
	var raw struct {
		Kind string  `json:"kind"`
		PID  int     `json:"pid"`
		Path string  `json:"path"`
		TS   float64 `json:"ts"`
	}
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return Event{}, false
	}
	if raw.PID == 0 || raw.Path == "" {
		return Event{}, false
	}
	kind := KindOpen
	if raw.Kind != "" {
		kind = Kind(raw.Kind)
	}
	return Event{Kind: kind, PID: raw.PID, Path: raw.Path, TS: raw.TS}, true
}
