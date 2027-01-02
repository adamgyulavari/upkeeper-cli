package run_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/adamgyulavari/upkeeper-cli/agent/collect"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

const (
	dockerRepo = "https://download.docker.com/linux/ubuntu noble/stable"
	dokkuRepo  = "https://packagecloud.io/dokku/dokku/ubuntu/ noble/main"
)

// D-4 (FT-F30): the staging server's third-party packages. Docker's and
// Dokku's repositories offer updates; some are plain upgrades, dokku and
// docker-ce are kept back (they need new packages).
func stagingThirdParty(ev *env) {
	docker := collect.AptUpgrade{Origins: []string{"Docker CE:noble"}}
	dokku := collect.AptUpgrade{Origins: []string{"dokku:noble"}}
	up := func(base collect.AptUpgrade, pkg, from, to string) collect.AptUpgrade {
		base.Package, base.From, base.To = pkg, from, to
		return base
	}
	ev.w.Apt = append(ev.w.Apt,
		up(docker, "containerd.io", "1.6.21-1", "1.7.28-1"),
		up(docker, "docker-ce-cli", "5:24.0.2-1~ubuntu.24.04~noble", "5:29.1.0-1~ubuntu.24.04~noble"),
		up(docker, "docker-buildx-plugin", "0.10.5-1~ubuntu.24.04~noble", "0.29.1-1~ubuntu.24.04~noble"),
		up(docker, "docker-compose-plugin", "2.18.1-1~ubuntu.24.04~noble", "2.40.3-1~ubuntu.24.04~noble"),
		up(docker, "docker-ce-rootless-extras", "5:24.0.2-1~ubuntu.24.04~noble", "5:29.1.0-1~ubuntu.24.04~noble"),
		up(dokku, "herokuish", "0.7.2", "0.11.3"),
		up(dokku, "plugn", "0.12.0", "0.14.0"),
		up(dokku, "sshcommand", "0.16.0", "0.18.0"),
	)
	ev.w.KeptBack = []string{"docker-ce", "dokku"}
	ev.w.Installed["dokku"] = "0.36.0"
	ev.w.Installed["docker-ce"] = "5:24.0.2-1~ubuntu.24.04~noble"
	ev.w.Candidates = map[string]string{"dokku": "0.38.34", "docker-ce": "5:29.1.0-1~ubuntu.24.04~noble"}
	ev.w.Origins = map[string]string{"dokku": "dokku:noble"}
	ev.w.Repos = map[string]string{"dokku": dokkuRepo, "herokuish": dokkuRepo, "plugn": dokkuRepo, "sshcommand": dokkuRepo, "docker-ce": dockerRepo}
	for _, u := range ev.w.Apt {
		if slices.Equal(u.Origins, docker.Origins) {
			ev.w.Repos[u.Package] = dockerRepo
		}
	}
}

func TestThirdPartyPackagesAreListedPerRepository(t *testing.T) {
	for _, mode := range []protocol.Mode{protocol.ModeDryRun, protocol.ModeAuto} {
		t.Run(string(mode), func(t *testing.T) {
			ev := setup(t)
			ev.golden(t)
			stagingThirdParty(ev)
			res := ev.run(ev.job(mode, opensslKey))
			if res.Outcome != protocol.OutcomeDone {
				t.Fatalf("outcome %s: %+v", res.Outcome, res)
			}
			want := map[string]string{
				"download.docker.com":   "From a third-party repository (download.docker.com): containerd.io, docker-buildx-plugin, docker-ce, docker-ce-cli, docker-ce-rootless-extras, docker-compose-plugin. upkeeper.sh only updates Ubuntu's own packages.",
				"packagecloud.io/dokku": "From a third-party repository (packagecloud.io/dokku): dokku, herokuish, plugn, sshcommand. upkeeper.sh only updates Ubuntu's own packages.",
			}
			for repo, why := range want {
				i := slices.IndexFunc(res.Skipped, func(s protocol.SkippedItem) bool { return s.Item.Subject == repo })
				if i < 0 {
					t.Errorf("no line for %s: %+v", repo, res.Skipped)
					continue
				}
				if res.Skipped[i].Reason != why {
					t.Errorf("%s:\n got %q\nwant %q", repo, res.Skipped[i].Reason, why)
				}
			}
			// One line per repository: no package of theirs is listed on its own.
			for _, s := range res.Skipped {
				if s.Item.Subject == "dokku" || s.Item.Subject == "herokuish" || s.Item.Subject == "containerd.io" {
					t.Errorf("listed on its own: %+v", s)
				}
			}
			// Nothing third-party is counted in the plan, or installed.
			for _, e := range ev.events {
				if e.Step == protocol.StepPlan && e.Status == protocol.StepOK && e.Detail["os"] != "1" {
					t.Errorf("plan counts %s OS updates: %s", e.Detail["os"], e.Message)
				}
			}
			for _, c := range ev.w.Calls {
				if strings.Contains(c, "install") && c != "apt-get install openssl=3.0.13-0ubuntu3.5" {
					t.Errorf("installed: %s", c)
				}
			}
		})
	}
}

// The Docker Engine line says when a newer version than the patch exists.
func TestDockerLineNamesNewerMajor(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	ev.w.DockerLatestPatch, ev.w.DockerLatestVersion = "28.3.3", "29.1.0"
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey, "docker|docker-ce|28.3.3"))
	i := slices.IndexFunc(res.Skipped, func(s protocol.SkippedItem) bool { return s.Item.Layer == protocol.LayerDocker })
	if i < 0 {
		t.Fatalf("no Docker line: %+v", res.Skipped)
	}
	want := "This agent version doesn't update Docker Engine yet, so Docker stays as it is. 28.3.3 is the latest 28.3 release; 29.1.0 is available too."
	if got := res.Skipped[i].Reason; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// Without a URL from madison, apt's origin label names the repository, but
// only when it's plain text: the repository writes the label itself.
func TestThirdPartyLabelFallbackIsChecked(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	ev.w.Apt = append(ev.w.Apt,
		collect.AptUpgrade{Package: "plainpkg", From: "1.0", To: "1.1", Origins: []string{"Example Repo:noble"}},
		collect.AptUpgrade{Package: "oddpkg", From: "1.0", To: "1.1", Origins: []string{"Odd <b>repo</b>:noble"}},
	)
	// Local repositories: madison names a file: URL, which has no host.
	ev.w.Repos = map[string]string{"plainpkg": "file:/srv/repo ./", "oddpkg": "file:/srv/odd ./"}
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey))
	want := map[string]string{
		"Example Repo":       "From a third-party repository (Example Repo): plainpkg. upkeeper.sh only updates Ubuntu's own packages.",
		"unknown repository": "From a third-party repository (unknown repository): oddpkg. upkeeper.sh only updates Ubuntu's own packages.",
	}
	for repo, why := range want {
		i := slices.IndexFunc(res.Skipped, func(s protocol.SkippedItem) bool { return s.Item.Subject == repo })
		if i < 0 {
			t.Errorf("no line for %s: %+v", repo, res.Skipped)
			continue
		}
		if res.Skipped[i].Reason != why {
			t.Errorf("%s:\n got %q\nwant %q", repo, res.Skipped[i].Reason, why)
		}
	}
	for _, s := range res.Skipped {
		if strings.Contains(s.Reason, "<b>") {
			t.Errorf("label reached the record: %q", s.Reason)
		}
	}
}
