package sessiongrant

import "testing"

func TestProfilesAreCoherent(t *testing.T) {
	off, ok := ExpandProfile("offline")
	if !ok || len(off) != 0 {
		t.Fatalf("offline must grant nothing, got %v (ok=%v)", off, ok)
	}
	inst, ok := ExpandProfile("install")
	if !ok || len(inst) == 0 {
		t.Fatal("install must grant the registries")
	}
	for _, must := range []string{"registry.npmjs.org", "pypi.org", "proxy.golang.org", "api.nuget.org"} {
		if !contains(inst, must) {
			t.Fatalf("install profile is missing %s", must)
		}
	}

	for _, forbidden := range []string{"github.com", "stackoverflow.com"} {
		if contains(inst, forbidden) {
			t.Fatalf("install profile must not grant %s — that is the dev profile", forbidden)
		}
	}
	dev, ok := ExpandProfile("dev")
	if !ok {
		t.Fatal("dev profile missing")
	}
	for _, must := range []string{"github.com", "api.github.com"} {
		if !contains(dev, must) {
			t.Fatalf("dev profile is missing %s", must)
		}
	}

	for _, d := range inst {
		if !contains(dev, d) {
			t.Fatalf("dev is not a superset of install: missing %s", d)
		}
	}
}

func TestUnknownProfileIsRefused(t *testing.T) {
	if _, ok := ExpandProfile("instal"); ok {
		t.Fatal("a misspelled profile must not resolve")
	}
	if names := ProfileNames(); len(names) < 3 {
		t.Fatalf("the error message needs the option list, got %v", names)
	}
}

func TestNoProfileGrantsEverything(t *testing.T) {
	for name := range Profiles {
		d, _ := ExpandProfile(name)
		for _, host := range d {
			if host == "*" || host == "" {
				t.Fatalf("profile %q grants %q", name, host)
			}
		}
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
