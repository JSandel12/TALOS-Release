package runner

import (
	"reflect"
	"testing"
)

func TestParseFindOutput(t *testing.T) {
	got := parseFindOutput("/ws/README.md\r\n\n  /ws/CLAUDE.md  \n/ws/README.md\n")
	want := []string{"/ws/README.md", "/ws/CLAUDE.md"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseFindOutput = %#v, want %#v", got, want)
	}
	if len(parseFindOutput("")) != 0 {
		t.Fatal("empty find output must produce no paths")
	}
}

func TestScannableRequiresBothContainerAndWorkspace(t *testing.T) {
	cases := []struct {
		p    sandboxPlan
		want bool
	}{
		{sandboxPlan{argv: []string{"docker", "run"}}, false},
		{sandboxPlan{container: "talos-s1"}, false},
		{sandboxPlan{workspace: "/ws"}, false},
		{sandboxPlan{container: "talos-s1", workspace: "/ws"}, true},
	}
	for _, c := range cases {
		if got := c.p.scannable(); got != c.want {
			t.Errorf("scannable(%+v) = %v, want %v", c.p, got, c.want)
		}
	}
}
