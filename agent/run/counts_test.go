package run_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/adamgyulavari/upkeeper-cli/agent/collect"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// D-5: the plan, the OS step and the summary count the same packages in the
// same words. The kernel item is several apt packages; the OS step says how
// many of them, and counts the new packages apt installs with the named ones.

func noble(pkg, from, to string) collect.AptUpgrade {
	return collect.AptUpgrade{Package: pkg, From: from, To: to, Origins: []string{"Ubuntu:24.04/noble-updates"}}
}

// newPkg makes apt's simulation and the install add pkg, as apt does for a
// new kernel ABI or a new dependency of a planned package.
func newPkg(ev *env, pkg, ver string) {
	ev.w.Apt = append(ev.w.Apt, noble(pkg, "", ver))
	ev.w.AptSimExtra = append(ev.w.AptSimExtra, fmt.Sprintf("Inst %s (%s Ubuntu:24.04/noble-updates [amd64])", pkg, ver))
	if ev.w.AlsoUpgrades == nil {
		ev.w.AlsoUpgrades = map[string]string{}
	}
	ev.w.AlsoUpgrades[pkg] = ver
}

// approveAll approves every auto item of the server's report, as the
// control plane does.
func approveAll(t *testing.T, ev *env) []string {
	t.Helper()
	rep, _ := ev.w.Plan(context.Background())
	var keys []string
	for _, it := range rep.Items {
		if it.Decision == protocol.Auto {
			keys = append(keys, protocol.ItemKey(it))
		}
	}
	return keys
}

func eventMsg(ev *env, step string, status protocol.StepStatus, prefix string) string {
	for _, e := range ev.events {
		if e.Step == step && e.Status == status && strings.HasPrefix(e.Message, prefix) {
			return e.Message
		}
	}
	return ""
}

func TestPackageCountsAgree(t *testing.T) {
	cases := []struct {
		name  string
		world func(ev *env)
		// plan and summary: items; osStep: apt packages.
		plan, osStep, summary string
		applied               int
	}{
		{
			// The field test's VM: the kernel's packages, two of them a new
			// ABI apt adds, next to ordinary updates.
			name: "kernel",
			world: func(ev *env) {
				ev.w.Apt = append(ev.w.Apt,
					noble("libc6", "2.39-0ubuntu8.3", "2.39-0ubuntu8.4"),
					noble("linux-virtual", "6.8.0.49.49", "6.8.0.50.50"),
					noble("linux-image-virtual", "6.8.0.49.49", "6.8.0.50.50"),
					noble("linux-headers-virtual", "6.8.0.49.49", "6.8.0.50.50"))
				newPkg(ev, "linux-image-6.8.0-50-generic", "6.8.0-50.51")
				newPkg(ev, "linux-modules-6.8.0-50-generic", "6.8.0-50.51")
			},
			plan:    "2 packages and the kernel",
			osStep:  "7 packages, 5 of them for the kernel",
			summary: "2 packages and the kernel",
			applied: 3,
		},
		{
			// Staging: a package installed as pkg=version brings a new
			// dependency, which is its own item in the plan.
			name: "new dependency",
			world: func(ev *env) {
				ev.w.Apt = append(ev.w.Apt, noble("ubuntu-advantage-tools", "31.2", "32.3"))
				newPkg(ev, "ubuntu-pro-client", "32.3")
			},
			plan:    "3 packages",
			osStep:  "3 packages",
			summary: "3 packages",
			applied: 3,
		},
	}
	for _, tc := range cases {
		for _, mode := range []protocol.Mode{protocol.ModeDryRun, protocol.ModeAuto} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				ev := setup(t)
				ev.golden(t)
				tc.world(ev)
				res := ev.run(ev.job(mode, approveAll(t, ev)...))
				if res.Outcome != protocol.OutcomeDone || len(res.Applied) != tc.applied {
					t.Fatalf("outcome %s, applied %+v, skipped %+v", res.Outcome, res.Applied, res.Skipped)
				}
				if got, want := eventMsg(ev, protocol.StepPlan, protocol.StepOK, "Plan:"), "Plan: "+tc.plan+" to apply, "; !strings.HasPrefix(got, want) {
					t.Errorf("plan %q, want prefix %q", got, want)
				}
				if got := eventMsg(ev, protocol.StepOS, protocol.StepStart, "Upgrading"); !strings.HasPrefix(got, "Upgrading "+tc.osStep+": ") {
					t.Errorf("os start %q, want %q", got, tc.osStep)
				}
				done, sum := "Upgraded "+tc.osStep+".", "Updated "+tc.summary+"."
				if mode == protocol.ModeDryRun {
					done, sum = "Would upgrade "+tc.osStep+".", "Dry run: would update "+tc.summary+"."
				}
				if eventMsg(ev, protocol.StepOS, protocol.StepOK, done) == "" {
					t.Errorf("no OS step %q in %+v", done, ev.events)
				}
				if !strings.HasPrefix(res.Summary, sum) {
					t.Errorf("summary %q, want %q", res.Summary, sum)
				}
				checkVoice(t, ev, res)
			})
		}
	}
}

// A new package apt said it would add but dpkg doesn't have afterwards
// isn't counted as upgraded.
func TestUpgradedCountsWhatDpkgHas(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	newPkg(ev, "libnew1", "1.0")
	delete(ev.w.AlsoUpgrades, "libnew1")
	res := ev.run(ev.job(protocol.ModeAuto, approveAll(t, ev)...))
	if res.Outcome != protocol.OutcomeDone {
		t.Fatalf("outcome %s: %+v", res.Outcome, res)
	}
	if eventMsg(ev, protocol.StepOS, protocol.StepOK, "Upgraded 1 package.") == "" {
		t.Errorf("events %+v", ev.events)
	}
}
