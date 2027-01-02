package run_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// D-2: every package apt leaves pending is in the record with apt's reason
// and isn't counted in the plan. The situations are the M1 field test's:
// a held library and two packages that need its new version, a phased
// linux-base, and a package apt keeps back for a removal.
func fieldTestApt(ev *env) {
	ev.w.Held = []string{"libglib2.0-0t64"}
	ev.w.KeptBack = []string{"gir1.2-glib-2.0", "libglib2.0-0t64", "libglib2.0-bin", "ubuntu-advantage-tools"}
	ev.w.Phased = []string{"linux-base"}
	ev.w.Installed["libglib2.0-0t64"] = "2.80.0-6ubuntu3.1"
	ev.w.Installed["libglib2.0-bin"] = "2.80.0-6ubuntu3.1"
	ev.w.Installed["gir1.2-glib-2.0"] = "2.80.0-6ubuntu3.1"
	ev.w.Installed["linux-base"] = "4.5ubuntu9"
	ev.w.Installed["ubuntu-advantage-tools"] = "31.2"
	ev.w.Candidates = map[string]string{
		"libglib2.0-0t64": "2.80.0-6ubuntu3.2", "libglib2.0-bin": "2.80.0-6ubuntu3.2", "gir1.2-glib-2.0": "2.80.0-6ubuntu3.2",
		"linux-base": "4.5ubuntu9+22.04.1", "ubuntu-advantage-tools": "32.3",
	}
	ev.w.NeedsHeld = map[string]string{
		"libglib2.0-bin":  "libglib2.0-0t64 (= 2.80.0-6ubuntu3.2)",
		"gir1.2-glib-2.0": "libglib2.0-0t64 (= 2.80.0-6ubuntu3.2)",
	}
}

func TestLeftBehindPackagesAreListed(t *testing.T) {
	for _, mode := range []protocol.Mode{protocol.ModeDryRun, protocol.ModeAuto} {
		t.Run(string(mode), func(t *testing.T) {
			ev := setup(t)
			ev.golden(t)
			fieldTestApt(ev)
			res := ev.run(ev.job(mode, opensslKey))
			if res.Outcome != protocol.OutcomeDone {
				t.Fatalf("outcome %s: %+v", res.Outcome, res)
			}
			want := map[string]string{
				"libglib2.0-0t64":        "Held with apt-mark hold on this server.",
				"libglib2.0-bin":         "Needs libglib2.0-0t64 2.80.0-6ubuntu3.2, which is held.",
				"gir1.2-glib-2.0":        "Needs libglib2.0-0t64 2.80.0-6ubuntu3.2, which is held.",
				"linux-base":             "Ubuntu is releasing this update gradually (phased); it's included when it reaches this server.",
				"ubuntu-advantage-tools": "Needs packages to be added or removed, which an automatic run doesn't do.",
			}
			for pkg, why := range want {
				var got *protocol.SkippedItem
				for i, s := range res.Skipped {
					if s.Item.Subject == pkg {
						if got != nil {
							t.Errorf("%s skipped twice", pkg)
						}
						got = &res.Skipped[i]
					}
				}
				if got == nil {
					t.Errorf("%s not in Skipped: %+v", pkg, res.Skipped)
					continue
				}
				if !strings.HasPrefix(got.Reason, why) {
					t.Errorf("%s: %q, want %q", pkg, got.Reason, why)
				}
				if got.Item.Layer != protocol.LayerOS || got.Item.From != ev.w.Installed[pkg] || got.Item.To != ev.w.Candidates[pkg] {
					t.Errorf("%s item %+v", pkg, got.Item)
				}
				if slices.ContainsFunc(res.Applied, func(it protocol.Item) bool { return it.Subject == pkg }) {
					t.Errorf("%s applied", pkg)
				}
			}
			// The plan counts only what the run installs.
			var plan protocol.RunEvent
			for _, e := range ev.events {
				if e.Step == protocol.StepPlan && e.Status == protocol.StepOK {
					plan = e
				}
			}
			if plan.Detail["os"] != "1" || !strings.HasPrefix(plan.Message, "Plan: 1 package to apply, 5 skipped.") {
				t.Errorf("plan %q %v", plan.Message, plan.Detail)
			}
			if len(res.Applied) != 1 || res.Applied[0].Subject != "openssl" {
				t.Errorf("applied %+v", res.Applied)
			}
		})
	}
}

// An update approved from an older report that has since been held is
// listed as held, not as "no longer pending", and only once.
func TestApprovedThenHeldIsListedAsHeld(t *testing.T) {
	ev := setup(t)
	fieldTestApt(ev)
	res := ev.run(ev.job(protocol.ModeDryRun, opensslKey, "os|libglib2.0-0t64|2.80.0-6ubuntu3.2"))
	n := 0
	for _, s := range res.Skipped {
		if s.Item.Subject == "libglib2.0-0t64" {
			n++
			if !strings.HasPrefix(s.Reason, "Held with apt-mark hold") {
				t.Errorf("%q", s.Reason)
			}
		}
	}
	if n != 1 {
		t.Errorf("listed %d times: %+v", n, res.Skipped)
	}
}

// When apt's answers can't be read, the packages are still listed.
func TestLeftBehindWithoutVersions(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	ev.w.KeptBack = []string{"libfoo1"}
	res := ev.run(ev.job(protocol.ModeDryRun, opensslKey))
	if r := skipReason(res, "libfoo1"); !strings.HasPrefix(r, "Needs packages to be added or removed") {
		t.Errorf("%q in %+v", r, res.Skipped)
	}
	if res.Outcome != protocol.OutcomeDone {
		t.Errorf("outcome %s", res.Outcome)
	}
}

// Docker's packages are reported with the Docker Engine item, not here.
func TestLeftBehindSkipsDockerPackages(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	ev.w.KeptBack = []string{"containerd.io", "docker-ce"}
	res := ev.run(ev.job(protocol.ModeDryRun, opensslKey))
	if skipReason(res, "containerd.io") != "" || skipReason(res, "docker-ce") != "" {
		t.Errorf("%+v", res.Skipped)
	}
}

// A package apt kept back at planning but upgraded during the run (pulled
// in by a planned package) isn't listed as left behind after a real run.
// A dry run changes nothing, so it keeps the planning-time list.
func TestLeftBehindUpgradedByTheRunIsNotListed(t *testing.T) {
	for _, mode := range []protocol.Mode{protocol.ModeDryRun, protocol.ModeAuto} {
		t.Run(string(mode), func(t *testing.T) {
			ev := setup(t)
			ev.golden(t)
			fieldTestApt(ev)
			ev.w.AlsoUpgrades = map[string]string{"ubuntu-advantage-tools": "32.3"}
			res := ev.run(ev.job(mode, opensslKey))
			if res.Outcome != protocol.OutcomeDone {
				t.Fatalf("outcome %s: %+v", res.Outcome, res)
			}
			got := skipReason(res, "ubuntu-advantage-tools")
			if mode == protocol.ModeDryRun && !strings.HasPrefix(got, "Needs packages to be added or removed") {
				t.Errorf("dry run: %q in %+v", got, res.Skipped)
			}
			if mode == protocol.ModeAuto && got != "" {
				t.Errorf("upgraded by the run but listed: %q", got)
			}
			// The ones still pending stay listed.
			for _, p := range []string{"libglib2.0-0t64", "libglib2.0-bin", "gir1.2-glib-2.0", "linux-base"} {
				if skipReason(res, p) == "" {
					t.Errorf("%s not listed: %+v", p, res.Skipped)
				}
			}
		})
	}
}

// A package that is in the plan and also in apt's kept-back list is
// applied and listed once, as planned, never also as left behind.
func TestPlannedPackageIsNotLeftBehind(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	ev.w.KeptBack = []string{"openssl"}
	ev.w.Candidates = map[string]string{"openssl": "3.0.13-0ubuntu3.5"}
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey))
	if r := skipReason(res, "openssl"); r != "" {
		t.Errorf("openssl skipped: %q", r)
	}
	if len(res.Applied) != 1 || res.Applied[0].Subject != "openssl" {
		t.Errorf("applied %+v", res.Applied)
	}
}

// A name the queries can't take (multiarch) is listed without versions and
// doesn't cost the other packages theirs.
func TestLeftBehindMultiarchName(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	ev.w.KeptBack = []string{"libfoo1", "libfoo1:i386"}
	ev.w.Installed["libfoo1"] = "1.0"
	ev.w.Candidates = map[string]string{"libfoo1": "1.1"}
	res := ev.run(ev.job(protocol.ModeDryRun, opensslKey))
	var foo, multi *protocol.SkippedItem
	for i, s := range res.Skipped {
		switch s.Item.Subject {
		case "libfoo1":
			foo = &res.Skipped[i]
		case "libfoo1:i386":
			multi = &res.Skipped[i]
		}
	}
	if foo == nil || foo.Item.From != "1.0" || foo.Item.To != "1.1" {
		t.Errorf("libfoo1: %+v", foo)
	}
	if multi == nil || multi.Item.From != "" || multi.Item.To != "" {
		t.Errorf("libfoo1:i386: %+v", multi)
	}
}
