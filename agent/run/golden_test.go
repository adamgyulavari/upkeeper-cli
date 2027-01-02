package run_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/adamgyulavari/upkeeper-cli/agent/discover"
	"github.com/adamgyulavari/upkeeper-cli/agent/run"
	"github.com/adamgyulavari/upkeeper-cli/agent/versions"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// Golden run records. Each file in testdata/golden is everything a scenario
// does that someone outside the engine can see: the events and the writes
// in the order they happened, the run record, and the files left on the
// server. A refactor that leaves them alone changed nothing; a change that
// is meant shows up as a diff to review:
//
//	go test ./agent/run -update
//
// Run that as a normal user: as root, a test that needs a read-only
// directory is skipped and its file isn't rewritten.
//
// Times are shown relative to the start of the test and the temp directory
// as <root>, so the files are the same on every machine.

var update = flag.Bool("update", false, "rewrite the golden run records in testdata/golden")

// goldenRun is one call to the engine.
type goldenRun struct {
	Call  string         `json:"call"` // run or recover
	Steps []goldenStep   `json:"steps"`
	Res   any            `json:"result"`
	Files map[string]any `json:"files"` // path and mode → content, once the call returned
}

// goldenStep is an event or a write, whichever came next.
type goldenStep struct {
	Event *protocol.RunEvent `json:"event,omitempty"`
	Write string             `json:"write,omitempty"`
}

type recorder struct {
	ev     *env
	run    goldenRun
	calls  int // writes already in run.Steps
	policy []byte
}

const policyFile = "etc/policy.yaml"

func (ev *env) record(call string) *recorder {
	return &recorder{ev: ev, run: goldenRun{Call: call, Steps: []goldenStep{}}, calls: len(ev.w.Calls), policy: readTree(ev.root)[policyFile].data}
}

func (r *recorder) writes() {
	for ; r.calls < len(r.ev.w.Calls); r.calls++ {
		r.run.Steps = append(r.run.Steps, goldenStep{Write: r.ev.w.Calls[r.calls]})
	}
}

func (r *recorder) event(e protocol.RunEvent) {
	r.writes()
	r.run.Steps = append(r.run.Steps, goldenStep{Event: &e})
}

func (r *recorder) done(res any) {
	r.writes()
	r.run.Res, r.run.Files = res, map[string]any{}
	for p, f := range readTree(r.ev.root) {
		if p == policyFile && bytes.Equal(f.data, r.policy) {
			continue // the engine only reads it; shown if that ever changes
		}
		var content any = strings.Split(strings.TrimSuffix(string(f.data), "\n"), "\n")
		if strings.HasSuffix(p, ".json") && json.Valid(f.data) {
			content = json.RawMessage(f.data)
		}
		r.run.Files[fmt.Sprintf("%s (%04o)", p, f.mode)] = content
	}
	r.ev.runs = append(r.ev.runs, r.run)
}

type treeFile struct {
	data []byte
	mode fs.FileMode
}

// readTree reads every file below root.
func readTree(root string) map[string]treeFile {
	out := map[string]treeFile{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		out[rel] = treeFile{b, fi.Mode().Perm()}
		return err
	})
	if err != nil {
		panic(err)
	}
	return out
}

var (
	goldenTime = regexp.MustCompile(`20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)
	goldenDate = regexp.MustCompile(`\b20\d\d-\d\d-\d\d\b`)
	goldenTemp = regexp.MustCompile(`(\.upkeeper\.yml)-[0-9a-f]{16}\b`)
	goldenName = regexp.MustCompile(`[^A-Za-z0-9_/.-]+`)
)

// golden compares every engine call of this test with its golden file when
// the test ends. A test with more than one server names the extra ones.
func (ev *env) golden(t *testing.T, name ...string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", goldenName.ReplaceAllString(strings.Join(append([]string{t.Name()}, name...), "."), "")+".json")
	t.Cleanup(func() {
		got := ev.render(t)
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("no golden run record (go test ./agent/run -update writes it): %v", err)
			return
		}
		if !bytes.Equal(got, want) {
			t.Errorf("the run differs from %s; if that's meant, run go test ./agent/run -update and review the diff\n%s", path, firstDiff(want, got))
		}
	})
}

func (ev *env) render(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ev.runs); err != nil {
		t.Fatal(err)
	}
	out := strings.ReplaceAll(b.String(), ev.root, "<root>")
	out = goldenTime.ReplaceAllStringFunc(out, func(s string) string {
		at, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return "<start+" + at.Sub(ev.start).String() + ">"
	})
	// The override is written to a temp file with a random name first.
	out = goldenTemp.ReplaceAllString(out, "$1-<random>")
	// A day in a sentence depends on when the test runs.
	return []byte(goldenDate.ReplaceAllString(out, "<date>"))
}

// firstDiff shows the first line that differs, with a little context.
func firstDiff(want, got []byte) string {
	w, g := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	part := func(l []string) string { return strings.Join(l[max(0, min(i-2, len(l))):min(i+3, len(l))], "\n") }
	return fmt.Sprintf("line %d, want:\n%s\ngot:\n%s", i+1, part(w), part(g))
}

// The same story as TestIntegrationUpdateAndUndo, without Docker: an update
// that works, then a release that crash-loops. The undo goes back to the
// version the first run wrote, not to the one in the user's compose file.
func TestUndoGoesBackToTheEarlierOverride(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	if res := ev.run(ev.job(protocol.ModeAuto, ev.versionBump())); res.Outcome != protocol.OutcomeDone {
		t.Fatalf("first: %+v", res)
	}
	ev.w.Updates = []discover.ImageUpdate{{Project: "app", Service: "redis", Image: "redis:7.4.2", FromTag: "7.4.2", ToTag: "7.4.3", Change: versions.Patch, ToDigest: dgLatst}}
	ev.w.Registry["redis@"+dgLatst] = "sha256:redis-7.4.3"
	ev.w.CrashLoop["sha256:redis-7.4.3"] = true
	ev.clock.T = ev.clock.T.Add(21 * time.Hour)
	if res := ev.run(ev.job(protocol.ModeAuto, "image|app/redis|7.4.3")); res.Outcome != protocol.OutcomeUndone || res.Frozen {
		t.Fatalf("second: %+v", res)
	}
	if c := ev.w.Container("app", "redis"); c.ImageID != "sha256:redis-7.4.2" {
		t.Errorf("redis runs %s", c.ImageID)
	}
	ov, _, err := run.ReadOverride(filepath.Join(ev.w.Root, "app", run.OverrideName))
	if err != nil || ov["redis"] != "redis:7.4.2" {
		t.Errorf("override %v %v", ov, err)
	}
}

// A run cut off while Compose recreates a container, with the files the
// engine itself had written by then. The golden file holds run.json as the
// next start of the agent finds it, and what Recover makes of it.
func TestCutOffDuringAnImageUpdate(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	key := ev.versionBump()
	cut := &cutRunner{ev: ev}
	ev.e.Runner = cut
	ev.run(ev.job(protocol.ModeAuto, opensslKey, key))
	if cut.files == nil {
		t.Fatal("compose up never ran")
	}
	// The engine can't be killed inside a test, so the run above went on to
	// its end. Put the server back to the moment of the cut and forget it.
	for p := range readTree(ev.root) {
		os.Remove(filepath.Join(ev.root, p))
	}
	for p, f := range cut.files {
		if err := os.WriteFile(filepath.Join(ev.root, p), f.data, f.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(ev.root, p), f.mode); err != nil { // whatever the umask
			t.Fatal(err)
		}
	}
	for timer := range ev.w.Timers {
		ev.w.Timers[timer] = false
	}
	ev.w.Calls, ev.runs = nil, nil
	ev.record("cut off").done(nil)

	res := ev.recover()
	if res == nil || !res.Frozen || len(res.Applied) != 1 || res.Applied[0].Subject != "openssl" {
		t.Fatalf("%+v", res)
	}
	if !ev.w.Timers["apt-daily.timer"] || !ev.w.Timers["apt-daily-upgrade.timer"] {
		t.Errorf("timers not started again: %v", ev.w.Timers)
	}
}

// cutRunner keeps a copy of the server's files at the first compose up.
type cutRunner struct {
	ev    *env
	files map[string]treeFile
}

func (c *cutRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	n := len(c.ev.w.Calls)
	out, err := c.ev.w.Run(ctx, name, args...)
	if c.files == nil && len(c.ev.w.Calls) > n && strings.HasPrefix(c.ev.w.Calls[n], "compose up") {
		c.files = readTree(c.ev.root)
	}
	return out, err
}
