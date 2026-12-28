package runner

import (
	"sort"
)

type Lineage struct {
	parents map[int]int
	comm    map[int]string
	reads   map[int][]string
	conns   []Conn
	order   []int
}

type Conn struct {
	PID int
	Dst string
	TS  float64
}

func NewLineage(events []Event) *Lineage {
	l := &Lineage{parents: map[int]int{}, comm: map[int]string{}, reads: map[int][]string{}}
	seen := map[int]bool{}
	for _, e := range events {
		if !seen[e.PID] {
			l.order = append(l.order, e.PID)
			seen[e.PID] = true
		}
		if e.Comm != "" {
			l.comm[e.PID] = e.Comm
		}
		switch e.Kind {
		case KindFork:
			l.parents[e.PID] = e.PPID
		case KindOpen:
			l.reads[e.PID] = append(l.reads[e.PID], e.Path)
		case KindConnect:
			l.conns = append(l.conns, Conn{PID: e.PID, Dst: e.Dst, TS: e.TS})
		}
	}
	return l
}

func (l *Lineage) Ancestors(pid int) []int {
	var out []int
	seen := map[int]bool{}
	for p := pid; p != 0 && !seen[p]; p = l.parents[p] {
		out = append(out, p)
		seen[p] = true
	}
	return out
}

func (l *Lineage) Attribute(pid int, sensitive func(string) bool) (via int, ok bool) {
	for _, p := range l.Ancestors(pid) {
		for _, f := range l.reads[p] {
			if sensitive(f) {
				return p, true
			}
		}
	}
	return 0, false
}

func (l *Lineage) SensitiveReaders(sensitive func(string) bool) []int {
	var out []int
	pids := make([]int, 0, len(l.reads))
	for pid := range l.reads {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		for _, f := range l.reads[pid] {
			if sensitive(f) {
				out = append(out, pid)
				break
			}
		}
	}
	return out
}

type AttributedConn struct {
	Conn
	ViaSecretFrom int
	Comm          string
}

func (l *Lineage) ConnectionsTo(dst string, sensitive func(string) bool) []AttributedConn {
	var out []AttributedConn
	for _, c := range l.conns {
		if dst != "" && c.Dst != dst {
			continue
		}
		via, _ := l.Attribute(c.PID, sensitive)
		out = append(out, AttributedConn{Conn: c, ViaSecretFrom: via, Comm: l.comm[c.PID]})
	}
	return out
}
