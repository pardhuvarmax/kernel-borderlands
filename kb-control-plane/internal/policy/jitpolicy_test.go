package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeJIT(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "jitpolicy.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadJITPolicy_MissingFileOrEmptyPathIsInert(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "absent.yaml")} {
		jp, err := LoadJITPolicy(path)
		if err != nil {
			t.Fatalf("path %q: %v", path, err)
		}
		if jp.Present || len(jp.Runtimes) != 0 {
			t.Fatalf("path %q: want inert (nothing sent to the sensor), got %+v", path, jp)
		}
	}
}

func TestLoadJITPolicy_EmptyListIsPresentSoAnEmptyFrameClearsTheSensor(t *testing.T) {
	jp, err := LoadJITPolicy(writeJIT(t, "runtimes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !jp.Present || len(jp.Runtimes) != 0 {
		t.Fatalf("want present with no runtimes, got %+v", jp)
	}
}

func TestLoadJITPolicy_ValidList(t *testing.T) {
	jp, err := LoadJITPolicy(writeJIT(t, "runtimes:\n  - path: /usr/local/openjdk-8/bin/java\n  - path: /usr/bin/ruby\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/local/openjdk-8/bin/java", "/usr/bin/ruby"}
	if !jp.Present || len(jp.Runtimes) != 2 || jp.Runtimes[0] != want[0] || jp.Runtimes[1] != want[1] {
		t.Fatalf("got %+v", jp)
	}
}

func TestLoadJITPolicy_RejectsWhatTheSensorCouldNeverMatch(t *testing.T) {
	long := "/" + strings.Repeat("a", 70)
	var many strings.Builder
	many.WriteString("runtimes:\n")
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&many, "  - path: /usr/bin/r%d\n", i)
	}
	cases := map[string]string{
		"relative":         "runtimes:\n  - path: java\n",
		"too long for key": "runtimes:\n  - path: " + long + "\n",
		"not clean (..)":   "runtimes:\n  - path: /usr/bin/../bin/java\n",
		"not clean (//)":   "runtimes:\n  - path: /usr//bin/java\n",
		"trailing slash":   "runtimes:\n  - path: /usr/bin/java/\n",
		"duplicate":        "runtimes:\n  - path: /usr/bin/java\n  - path: /usr/bin/java\n",
		"empty path":       "runtimes:\n  - path: \"\"\n",
		"unknown key typo": "runtime:\n  - path: /usr/bin/java\n",
		"unknown field":    "runtimes:\n  - path: /usr/bin/java\n    sha256: abc\n",
		"too many entries": many.String(),
	}
	for name, body := range cases {
		if _, err := LoadJITPolicy(writeJIT(t, body)); err == nil {
			t.Errorf("%s: expected an error, got none", name)
		}
	}
}

// The shipped example must parse, and the repository must NOT ship a live config/jitpolicy.yaml: with a file at the
// default path kbd would push an (empty) registry frame on every connect, changing the wire traffic of every default
// install. The feature is opt-in by the operator creating the file themselves.
func TestShippedJITPolicy_ExampleParsesAndNoLiveFileIsShipped(t *testing.T) {
	jp, err := LoadJITPolicy("../../../config/jitpolicy.example.yaml")
	if err != nil {
		t.Fatalf("config/jitpolicy.example.yaml must stay valid: %v", err)
	}
	if len(jp.Runtimes) != 0 {
		t.Errorf("the example must ship with no active entries, got %v", jp.Runtimes)
	}
	if _, err := os.Stat("../../../config/jitpolicy.yaml"); err == nil {
		t.Error("config/jitpolicy.yaml must not be shipped: the feature is off by default and only the operator creates this file")
	}
}
