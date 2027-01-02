package run_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/adamgyulavari/upkeeper-cli/agent/collect"
	"github.com/adamgyulavari/upkeeper-cli/agent/discover"
	"github.com/adamgyulavari/upkeeper-cli/agent/versions"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// containerdPatch makes a patch of Docker's containerd.io pending. The
// report rates it auto; this agent version doesn't apply it.
func containerdPatch(ev *env) {
	ev.w.Apt = append(ev.w.Apt, collect.AptUpgrade{Package: "containerd.io", From: "1.7.27-1", To: "1.7.28-1", Origins: []string{"Docker CE:noble"}})
	if ev.w.Repos == nil {
		ev.w.Repos = map[string]string{}
	}
	ev.w.Repos["containerd.io"] = dockerRepo
}

// "auto" in the report means a run applies it or a standing rule leaves it
// alone. Approving every auto item, as the control plane does, therefore
// ends `done`, on a server with one of each kind of update.
func TestEveryAutoItemIsAppliedOrStanding(t *testing.T) {
	for _, mode := range []protocol.Mode{protocol.ModeDryRun, protocol.ModeAuto} {
		t.Run(string(mode), func(t *testing.T) {
			ev := setup(t)
			ev.golden(t)
			ev.versionBump()
			ev.w.Apt = append(ev.w.Apt,
				noble("linux-image-virtual", "6.8.0.49.49", "6.8.0.50.50"),
				noble("docker-compose", "1.29.2-6", "1.29.2-7"),
				collect.AptUpgrade{Package: "plugn", From: "0.12.0", To: "0.14.0", Origins: []string{"dokku:noble"}},
			)
			containerdPatch(ev)
			ev.w.DockerLatestPatch, ev.w.DockerLatestVersion = "28.3.3", "28.3.3"
			ev.w.AddService(collect.StandaloneProject, "dokku.postgres.db-1", "dokku/postgres:0.7.2-pg16", 5432)
			ev.w.Updates = append(ev.w.Updates, discover.ImageUpdate{Project: collect.StandaloneProject, Service: "dokku.postgres.db-1",
				Image: "dokku/postgres:0.7.2-pg16", FromTag: "0.7.2-pg16", ToTag: "0.7.4-pg16", Change: versions.Patch, ToDigest: dgLatst})

			approved := approveAll(t, ev)
			for _, k := range []string{opensslKey, "docker|containerd.io|1.7.28-1", "docker|docker-ce|28.3.3", "image|app/redis|7.4.2"} {
				if !slices.Contains(approved, k) {
					t.Fatalf("%s isn't auto, so the test covers less than it says: %v", k, approved)
				}
			}
			if !slices.ContainsFunc(approved, func(k string) bool { return strings.HasPrefix(k, "kernel|") }) {
				t.Fatalf("the kernel isn't auto: %v", approved)
			}

			res := ev.run(ev.job(mode, approved...))
			if res.Outcome != protocol.OutcomeDone {
				t.Errorf("outcome %s: %s\nskipped %+v", res.Outcome, res.Summary, res.Skipped)
			}
			for _, k := range approved {
				is := func(it protocol.Item) bool { return protocol.ItemKey(it) == k }
				applied := slices.ContainsFunc(res.Applied, is)
				skipped := slices.ContainsFunc(res.Skipped, func(s protocol.SkippedItem) bool { return is(s.Item) })
				if applied == skipped {
					t.Errorf("%s: applied %v, skipped %v", k, applied, skipped)
				}
				if docker := strings.HasPrefix(k, "docker|"); applied == docker {
					t.Errorf("%s: applied %v", k, applied)
				}
			}
			checkVoice(t, ev, res)
		})
	}
}

// The summary counts what standing rules leave behind, so a clean run on a
// server with pending packages doesn't read as up to date.
func TestSummaryCountsWhatStays(t *testing.T) {
	six := func(ev *env) { fieldTestApt(ev); containerdPatch(ev) }
	cases := []struct {
		name     string
		world    func(ev *env)
		dry, run string
	}{
		{"nothing stays", func(ev *env) {},
			"Dry run: would update 1 package. Nothing was changed.",
			"Updated 1 package. All 2 containers healthy."},
		// Five Ubuntu packages and containerd.io, which is in the record
		// twice (the Docker line and its repository's) but counted once.
		{"field test", six,
			"Dry run: would update 1 package. 6 updates stay as they are; the run record says why. Nothing was changed.",
			"Updated 1 package. All 2 containers healthy. 6 updates stay as they are; the run record says why."},
		{"nothing to apply", func(ev *env) { ev.w.Apt = nil; six(ev) },
			"Dry run: nothing to update automatically. 6 updates stay as they are; the run record says why. Nothing was changed.",
			"Nothing to update automatically. All 2 containers healthy. 6 updates stay as they are; the run record says why."},
		{"nothing pending", func(ev *env) { ev.w.Apt = nil },
			"Dry run: nothing to update. Nothing was changed.",
			"Nothing to update. All 2 containers healthy."},
		{"one stays", func(ev *env) { ev.w.Phased = []string{"linux-base"} },
			"Dry run: would update 1 package. 1 update stays as it is; the run record says why. Nothing was changed.",
			"Updated 1 package. All 2 containers healthy. 1 update stays as it is; the run record says why."},
		// Two repository lines, ten packages.
		{"third-party repositories", stagingThirdParty,
			"Dry run: would update 1 package. 10 updates stay as they are; the run record says why. Nothing was changed.",
			"Updated 1 package. All 2 containers healthy. 10 updates stay as they are; the run record says why."},
	}
	for _, tc := range cases {
		for mode, want := range map[protocol.Mode]string{protocol.ModeDryRun: tc.dry, protocol.ModeAuto: tc.run} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				ev := setup(t)
				tc.world(ev)
				res := ev.run(ev.job(mode, approveAll(t, ev)...))
				if res.Outcome != protocol.OutcomeDone {
					t.Errorf("outcome %s: %+v", res.Outcome, res.Skipped)
				}
				if res.Summary != want {
					t.Errorf("summary\n got %q\nwant %q", res.Summary, want)
				}
				checkVoice(t, ev, res)
			})
		}
	}
}

// A package apt upgraded along with a planned one didn't stay, so it isn't
// counted either.
func TestSummaryDoesNotCountWhatAptUpgradedAnyway(t *testing.T) {
	ev := setup(t)
	fieldTestApt(ev)
	ev.w.AlsoUpgrades = map[string]string{"ubuntu-advantage-tools": "32.3"}
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey))
	if want := "4 updates stay as they are; the run record says why."; !strings.HasSuffix(res.Summary, want) {
		t.Errorf("summary %q, want suffix %q", res.Summary, want)
	}
}

// Something going wrong still makes the run partial, next to the count.
func TestSkippedByThisRunIsStillPartial(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	containerdPatch(ev)
	ev.w.AptUpdateErr = errors.New("apt-get: exit status 100: E: Could not get lock /var/lib/apt/lists/lock")
	res := ev.run(ev.job(protocol.ModeAuto, approveAll(t, ev)...))
	want := "Nothing was updated; 1 approved update was skipped (see the run record). All 2 containers healthy. 1 update stays as it is; the run record says why."
	if res.Outcome != protocol.OutcomePartial || res.Summary != want {
		t.Errorf("%s\n got %q\nwant %q", res.Outcome, res.Summary, want)
	}
}
