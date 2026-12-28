package runner

import (
	"strings"
	"testing"
)

const (
	execLine = `          <...>-1234  [003] .... 12345.678901: sched_process_exec: filename=/usr/bin/npm pid=1234 old_pid=1234`
	forkLine = `            sh-1230  [001] .... 12345.679001: sched_process_fork: comm=sh pid=1230 child_comm=node child_pid=1240`
	connLine = `          node-1240  [002] .... 12345.680001: inet_sock_set_state: family=2 protocol=6 saddr=172.20.0.3 sport=41000 daddr=1.1.1.1 dport=443 skaddr=0x1 oldstate=2 newstate=1`
	hexLine  = `          node-1240  [002] .... 12345.680002: inet_sock_set_state: family=2 daddr=0x0100007F dport=8080`
)

func TestParseExecEvent(t *testing.T) {
	e, ok := ParseTraceLine(execLine)
	if !ok || e.Kind != KindExec || e.PID != 1234 || e.Path != "/usr/bin/npm" {
		t.Fatalf("exec line parsed to %+v ok=%v", e, ok)
	}
	if e.Comm != "<...>" {
		t.Fatalf("comm prefix should be read from the line, got %q", e.Comm)
	}
	if e.TS < 12345 || e.TS > 12346 {
		t.Fatalf("timestamp not parsed: %v", e.TS)
	}
}

func TestParseForkEvent(t *testing.T) {
	e, ok := ParseTraceLine(forkLine)
	if !ok || e.Kind != KindFork {
		t.Fatalf("fork line parsed to %+v ok=%v", e, ok)
	}
	if e.PID != 1240 || e.PPID != 1230 || e.Comm != "node" {
		t.Fatalf("child must be 1240 of parent 1230, got %+v", e)
	}
}

func TestParseConnectEvent(t *testing.T) {
	e, ok := ParseTraceLine(connLine)
	if !ok || e.Kind != KindConnect || e.PID != 1240 || e.Dst != "1.1.1.1:443" {
		t.Fatalf("connect line parsed to %+v ok=%v", e, ok)
	}
}

func TestHexAddressIsLabelledNotGuessed(t *testing.T) {
	e, ok := ParseTraceLine(hexLine)
	if !ok || !strings.HasPrefix(e.Dst, "hex:") {
		t.Fatalf("hex destination must be labelled, got %q", e.Dst)
	}
}

func TestUnknownTraceLineIsIgnored(t *testing.T) {
	for _, bad := range []string{"", "garbage", "  1234.5: irq_handler: vec=1", "x: y: z"} {
		if e, ok := ParseTraceLine(bad); ok {
			t.Fatalf("%q should not parse, got %+v", bad, e)
		}
	}
}

func TestParseOpenEvent(t *testing.T) {
	e, ok := ParseOpenEvent(`{"kind":"open","pid":1240,"path":"/workspace/.env","ts":12345.7}`)
	if !ok || e.Kind != KindOpen || e.PID != 1240 || e.Path != "/workspace/.env" {
		t.Fatalf("open event parsed to %+v ok=%v", e, ok)
	}
	if _, ok := ParseOpenEvent(`{"pid":0,"path":"/x"}`); ok {
		t.Fatal("an event without a pid must be rejected")
	}
}

func TestEventLineageAttributesThroughFork(t *testing.T) {
	events := []Event{
		{Kind: KindExec, PID: 1234, Path: "/usr/bin/npm", Comm: "npm"},
		{Kind: KindFork, PID: 1240, PPID: 1234, Comm: "node"},
		{Kind: KindOpen, PID: 1234, Path: "/workspace/.env"},
		{Kind: KindConnect, PID: 1240, Dst: "1.1.1.1:443"},
	}
	l := NewLineage(events)
	via, ok := l.Attribute(1240, SensitivePath)
	if !ok || via != 1234 {
		t.Fatalf("the child's connection must be attributed to the parent's read, got via=%d ok=%v", via, ok)
	}
	got := l.ConnectionsTo("1.1.1.1:443", SensitivePath)
	if len(got) != 1 || got[0].ViaSecretFrom != 1234 || got[0].Comm != "node" {
		t.Fatalf("want one attributed connection via 1234 from node, got %+v", got)
	}
}

func TestLineageReachesGrandparent(t *testing.T) {
	l := NewLineage([]Event{
		{Kind: KindExec, PID: 10, Comm: "npm"},
		{Kind: KindFork, PID: 20, PPID: 10, Comm: "node"},
		{Kind: KindFork, PID: 30, PPID: 20, Comm: "sh"},
		{Kind: KindOpen, PID: 10, Path: "/home/dev/.ssh/id_rsa"},
		{Kind: KindConnect, PID: 30, Dst: "evil.example:443"},
	})
	via, ok := l.Attribute(30, SensitivePath)
	if !ok || via != 10 {
		t.Fatalf("a grandchild must inherit the grandparent's read, got via=%d ok=%v", via, ok)
	}
}

func TestShortLivedProcessIsStillPresent(t *testing.T) {
	l := NewLineage([]Event{
		{Kind: KindFork, PID: 500, PPID: 10, Comm: "sh"},
		{Kind: KindConnect, PID: 500, Dst: "1.1.1.1:443"},
	})
	if len(l.ConnectionsTo("", nil)) != 1 {
		t.Fatal("a process that existed only between two samples must still be in the record")
	}
	if got := l.Ancestors(500); len(got) != 2 || got[0] != 500 || got[1] != 10 {
		t.Fatalf("ancestry must include the parent, got %v", got)
	}
}

func TestLineageAncestorsSurviveCycles(t *testing.T) {
	l := NewLineage([]Event{{Kind: KindFork, PID: 1, PPID: 2}, {Kind: KindFork, PID: 2, PPID: 1}})
	if got := l.Ancestors(1); len(got) != 2 {
		t.Fatalf("a cycle must terminate after visiting both, got %v", got)
	}
}
