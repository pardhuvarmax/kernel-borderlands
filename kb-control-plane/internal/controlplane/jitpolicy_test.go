package controlplane

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetJITPolicy_MissingFileIsOffAndMalformedFileIsAnError(t *testing.T) {
	cp := newTestControlPlane(t)

	if err := cp.SetJITPolicy(filepath.Join(t.TempDir(), "absent.yaml")); err != nil {
		t.Fatalf("a missing jitpolicy.yaml must leave the feature off, not fail kbd: %v", err)
	}
	if err := cp.SetJITPolicy(""); err != nil {
		t.Fatalf("an empty path must be inert: %v", err)
	}

	bad := filepath.Join(t.TempDir(), "jitpolicy.yaml")
	if err := os.WriteFile(bad, []byte("runtimes:\n  - path: java\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cp.SetJITPolicy(bad); err == nil {
		t.Fatal("a relative path can never match in the sensor; kbd must refuse the file instead of silently running without scoping")
	}

	good := filepath.Join(t.TempDir(), "jitpolicy.yaml")
	if err := os.WriteFile(good, []byte("runtimes:\n  - path: /usr/bin/ruby\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cp.SetJITPolicy(good); err != nil {
		t.Fatalf("a valid file: %v", err)
	}
}
