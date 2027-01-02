package run_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// R-6: the kernel item stands for several apt packages. Whether it was
// applied is decided by its kernel image, not by the item's name.

const (
	kernelKey   = "kernel|kernel|6.8.0-50-generic"
	kernelImg   = "linux-image-6.8.0-50-generic"
	replaced    = "A newer version replaced it after this run was planned; it's in the next run."
	rebootEvent = "The new kernel is used after the next reboot"
	rebootSum   = "The new kernel takes effect after the next reboot."
)

// pendingKernel makes a new kernel pending: two metapackages and the new
// image package. gone are the metapackages whose planned version apt-get
// update replaces; the image comes only while linux-image-virtual is there.
func pendingKernel(ev *env, gone ...string) {
	ev.w.Apt = append(ev.w.Apt,
		noble("linux-image-virtual", "6.8.0.49.49", "6.8.0.50.50"),
		noble("linux-headers-virtual", "6.8.0.49.49", "6.8.0.50.50"))
	for _, g := range gone {
		ev.w.AptGone[g] = true
	}
	if slices.Contains(gone, "linux-image-virtual") {
		ev.w.Apt = append(ev.w.Apt, noble(kernelImg, "", "6.8.0-50.51"))
		return
	}
	newPkg(ev, kernelImg, "6.8.0-50.51")
}

func skipReasons(res protocol.RunResult, layer protocol.Layer) []string {
	var out []string
	for _, s := range res.Skipped {
		if s.Item.Layer == layer {
			out = append(out, s.Reason)
		}
	}
	return out
}

func hasApplied(res protocol.RunResult, layer protocol.Layer) bool {
	return slices.ContainsFunc(res.Applied, func(it protocol.Item) bool { return it.Layer == layer })
}

func saysReboot(ev *env, res protocol.RunResult) bool {
	return strings.Contains(res.Summary, rebootSum) ||
		slices.ContainsFunc(ev.events, func(e protocol.RunEvent) bool { return strings.Contains(e.Message, rebootEvent) })
}

func TestKernelReplacedAfterPlanning(t *testing.T) {
	both := []string{"linux-image-virtual", "linux-headers-virtual"}
	cases := []struct {
		name     string
		gone     []string
		approved []string
		kernel   bool   // the kernel counts as applied
		install  string // the packages handed to apt
		outcome  protocol.Outcome
	}{
		{"all replaced, with another package", both, []string{opensslKey, kernelKey}, false,
			"openssl=3.0.13-0ubuntu3.5", protocol.OutcomePartial},
		{"all replaced, only the kernel", both, []string{kernelKey}, false, "", protocol.OutcomePartial},
		{"image replaced, headers not", both[:1], []string{opensslKey, kernelKey}, false,
			"openssl=3.0.13-0ubuntu3.5 linux-headers-virtual=6.8.0.50.50", protocol.OutcomePartial},
		{"headers replaced, image not", both[1:], []string{opensslKey, kernelKey}, true,
			"openssl=3.0.13-0ubuntu3.5 linux-image-virtual=6.8.0.50.50", protocol.OutcomeDone},
		{"nothing replaced", nil, []string{opensslKey, kernelKey}, true,
			"openssl=3.0.13-0ubuntu3.5 linux-image-virtual=6.8.0.50.50 linux-headers-virtual=6.8.0.50.50", protocol.OutcomeDone},
	}
	for _, tc := range cases {
		for _, mode := range []protocol.Mode{protocol.ModeDryRun, protocol.ModeAuto} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				ev := setup(t)
				ev.golden(t)
				pendingKernel(ev, tc.gone...)
				res := ev.run(ev.job(mode, tc.approved...))
				if res.Outcome != tc.outcome {
					t.Errorf("outcome %s, want %s: %+v", res.Outcome, tc.outcome, res)
				}
				if got := hasApplied(res, protocol.LayerKernel); got != tc.kernel {
					t.Errorf("kernel applied %v, want %v: %+v", got, tc.kernel, res.Applied)
				}
				var want []string
				if !tc.kernel {
					want = []string{replaced}
				}
				if got := skipReasons(res, protocol.LayerKernel); !slices.Equal(got, want) {
					t.Errorf("kernel skipped with %q, want %q", got, want)
				}
				if got := strings.Contains(res.Summary, "the kernel"); got != tc.kernel {
					t.Errorf("summary %q", res.Summary)
				}
				wet := mode == protocol.ModeAuto
				if got := saysReboot(ev, res); got != (tc.kernel && wet) {
					t.Errorf("reboot sentence %v: summary %q, events %+v", got, res.Summary, ev.events)
				}
				installs := ""
				for _, c := range ev.w.Calls {
					if s, ok := strings.CutPrefix(c, "apt-get install "); ok {
						installs += s
					}
				}
				if wet && installs != tc.install || !wet && installs != "" {
					t.Errorf("apt got %q, want %q", installs, tc.install)
				}
				if tc.install == "" && eventMsg(ev, protocol.StepOS, protocol.StepSkip, "Newer versions replaced these packages") == "" {
					t.Errorf("the timeline doesn't say nothing was installed: %+v", ev.events)
				}
				checkVoice(t, ev, res)
			})
		}
	}
}

// apt said it would add the kernel image, but dpkg doesn't have it.
func TestKernelNotInDpkgIsNotApplied(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	pendingKernel(ev)
	delete(ev.w.AlsoUpgrades, kernelImg)
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey, kernelKey))
	why := skipReasons(res, protocol.LayerKernel)
	if hasApplied(res, protocol.LayerKernel) || saysReboot(ev, res) || len(why) != 1 || !strings.Contains(why[0], "dpkg doesn't show this kernel") {
		t.Errorf("%+v", res)
	}
}

// The OS step fails and an image is updated: the summary must not promise a
// new kernel, and a replaced package is listed once.
func TestKernelNotPromisedWhenAptFails(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	pendingKernel(ev, "linux-image-virtual", "linux-headers-virtual")
	key := ev.versionBump()
	ev.w.AptInstallErr = errors.New("apt-get: exit status 100")
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey, kernelKey, key))
	if !hasApplied(res, protocol.LayerImage) || saysReboot(ev, res) {
		t.Errorf("%+v", res)
	}
	if got := skipReasons(res, protocol.LayerKernel); !slices.Equal(got, []string{replaced}) {
		t.Errorf("kernel skipped with %q", got)
	}
}

// The simulation of what's left fails: the replaced kernel keeps its own reason.
func TestReplacedKernelKeepsItsReasonWhenSimulationFails(t *testing.T) {
	ev := setup(t)
	ev.golden(t)
	pendingKernel(ev, "linux-image-virtual", "linux-headers-virtual")
	ev.w.AptSimExtra = append(ev.w.AptSimExtra, "Remv libfoo1 [1.0]")
	res := ev.run(ev.job(protocol.ModeAuto, opensslKey, kernelKey))
	if got := skipReasons(res, protocol.LayerKernel); !slices.Equal(got, []string{replaced}) {
		t.Errorf("kernel skipped with %q", got)
	}
	if got := skipReasons(res, protocol.LayerOS); len(got) != 1 || !strings.Contains(got[0], "would remove libfoo1") {
		t.Errorf("openssl skipped with %q", got)
	}
}

// The other two forms of the kernel item's version: a rebuild of the
// running release (Debian) and a metapackage on its own.
func TestKernelItemWithoutANewRelease(t *testing.T) {
	for _, tc := range []struct{ name, pkg, from, to, key string }{
		{"rebuild", "linux-image-6.8.0-49-generic", "6.8.0-49.49", "6.8.0-49.50", "kernel|kernel|6.8.0-49-generic (6.8.0-49.50)"},
		{"metapackage", "linux-image-virtual", "6.8.0.49.49", "6.8.0.50.50", "kernel|kernel|linux-image-virtual"},
	} {
		for _, gone := range []bool{false, true} {
			name := tc.name + "/pending"
			if gone {
				name = tc.name + "/replaced"
			}
			t.Run(name, func(t *testing.T) {
				ev := setup(t)
				ev.golden(t)
				ev.w.Apt = append(ev.w.Apt, noble(tc.pkg, tc.from, tc.to))
				ev.w.AptGone[tc.pkg] = gone
				res := ev.run(ev.job(protocol.ModeAuto, opensslKey, tc.key))
				if hasApplied(res, protocol.LayerKernel) == gone || saysReboot(ev, res) == gone {
					t.Errorf("%+v", res)
				}
			})
		}
	}
}
