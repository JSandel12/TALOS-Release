package main

import "testing"

func TestDispatchUsageAndUnknown(t *testing.T) {
	if code := dispatch(nil); code != 2 {
		t.Fatalf("no command: exit %d, want 2", code)
	}
	if code := dispatch([]string{"nope"}); code != 2 {
		t.Fatalf("unknown command: exit %d, want 2", code)
	}
	if code := dispatch([]string{"help"}); code != 0 {
		t.Fatalf("help: exit %d, want 0", code)
	}
}
