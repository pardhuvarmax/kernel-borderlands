package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// JIT runtime limits, matching the sensor's registry (kb-core/include/kb_jit_registry.h): a fixed
// 64-byte NUL-terminated key per path and at most 64 entries per frame.
const (
	JITPathKeySize = 64
	JITMaxRuntimes = 64
)

// JITPolicy is the operator's list of JIT runtimes (jitpolicy.yaml, docs/development/jit-scoping-design.md):
// executables whose anonymous-exec / RWX memory mappings are routine and must not, on their own, walk the
// process up the behaviour state machine. kbd pushes it to the sensor, which marks a process at exec when its
// executable path equals an entry exactly.
//
// Present distinguishes "no file" (nothing is sent; an older sensor is untouched and the feature is inert) from
// "a file with an empty list" (an empty frame is sent, which switches scoping off in a running sensor). To turn the
// feature off, empty the list rather than deleting the file.
type JITPolicy struct {
	Present  bool
	Runtimes []string
}

type jitPolicyFile struct {
	Runtimes []struct {
		Path string `yaml:"path"`
	} `yaml:"runtimes"`
}

// LoadJITPolicy reads jitpolicy.yaml. A missing or empty path is not an error (the feature is inert). Anything the
// sensor could never match is an error rather than a silent no-op: a relative or non-canonical path, a path that does
// not fit the 64-byte key, a duplicate, too many entries, or an unknown key (a typo such as "runtime:" must not quietly
// disable the feature; the not-yet-implemented "sha256" option is refused for the same reason).
func LoadJITPolicy(path string) (*JITPolicy, error) {
	jp := &JITPolicy{}
	if path == "" {
		return jp, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return jp, nil
		}
		return nil, fmt.Errorf("jitpolicy: %w", err)
	}
	var f jitPolicyFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("jitpolicy: parse %s: %w", path, err)
	}
	if len(f.Runtimes) > JITMaxRuntimes {
		return nil, fmt.Errorf("jitpolicy: %d runtimes in %s, at most %d are supported", len(f.Runtimes), path, JITMaxRuntimes)
	}
	seen := map[string]bool{}
	for _, r := range f.Runtimes {
		p := r.Path
		switch {
		case p == "":
			return nil, fmt.Errorf("jitpolicy: entry with an empty path in %s", path)
		case !filepath.IsAbs(p):
			return nil, fmt.Errorf("jitpolicy: path %q must be absolute", p)
		case filepath.Clean(p) != p:
			return nil, fmt.Errorf("jitpolicy: path %q is not canonical (use %q): the sensor compares paths exactly", p, filepath.Clean(p))
		case len(p) >= JITPathKeySize:
			return nil, fmt.Errorf("jitpolicy: path %q is %d bytes, the sensor key holds at most %d", p, len(p), JITPathKeySize-1)
		case seen[p]:
			return nil, fmt.Errorf("jitpolicy: duplicate path %q", p)
		}
		seen[p] = true
		jp.Runtimes = append(jp.Runtimes, p)
	}
	jp.Present = true
	return jp, nil
}
