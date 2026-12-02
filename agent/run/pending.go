package run

import (
	"regexp"
	"sort"
	"strings"

	"github.com/adamgyulavari/upkeeper-cli/agent/discover"
	"github.com/adamgyulavari/upkeeper-cli/agent/host"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// Reasons for packages apt leaves pending. Every package still upgradable
// after a run is in its record, so the record never reads as "up to date"
// while something is waiting.
const (
	reasonPhased  = "Ubuntu is releasing this update gradually (phased); it's included when it reaches this server."
	reasonRemoval = "Needs packages to be added or removed, which an automatic run doesn't do."
)

func reasonHeld(pkg string) string {
	return "Held with apt-mark hold on this server. Run `apt-mark unhold " + pkg + "` if you want it updated."
}

func reasonNeedsHeld(dep, ver string) string {
	if ver == "" {
		return "Needs a newer " + dep + ", which is held."
	}
	return "Needs " + dep + " " + ver + ", which is held."
}

// leftBehind lists the packages `apt-get -s upgrade` keeps back or defers
// (phased updates), each with apt's reason. They aren't part of the plan:
// an automatic run never installs them. Docker's packages are reported with
// the Docker Engine item instead.
//
// Everything here is read-only: dpkg-query for the installed versions,
// apt-cache madison for the new ones and, for packages that are kept back
// without being held themselves, apt's simulation of installing them, whose
// error names the held package they need.
func (r *runner) leftBehind() []protocol.SkippedItem {
	held := map[string]bool{}
	for _, h := range r.report.Packages.Held {
		held[h] = true
	}
	phased := map[string]bool{}
	var pkgs []string
	seen := map[string]bool{}
	add := func(p string, ph bool) {
		if seen[p] || host.IsDockerFamily(p) {
			return
		}
		seen[p] = true
		phased[p] = ph
		pkgs = append(pkgs, p)
	}
	for _, p := range r.in.Apt.KeptBack {
		add(p, false)
	}
	for _, p := range r.in.Apt.Phased {
		add(p, true)
	}
	if len(pkgs) == 0 {
		return nil
	}
	sort.Strings(pkgs)

	from := map[string]string{}
	if st, err := r.installedNames(pkgs); err == nil {
		for p, s := range st {
			from[p] = s.version
		}
	}
	to := r.candidates(pkgs)

	// Kept back but not held: ask apt why.
	var probe []host.PkgVersion
	for _, p := range pkgs {
		if !held[p] && !phased[p] && to[p] != "" {
			pv := host.PkgVersion{Name: p, Version: to[p]}
			if host.ValidPinned(pv) {
				probe = append(probe, pv)
			}
		}
	}
	needs := map[string][2]string{}
	if len(probe) > 0 {
		out, err := r.e.Runner.Run(r.ctx, "apt-get", host.AptSimInstallArgs(probe)...)
		text := string(out)
		if err != nil {
			text += "\n" + err.Error()
		}
		needs = unmetDepends(text)
	}

	var res []protocol.SkippedItem
	for _, p := range pkgs {
		it := protocol.Item{Layer: protocol.LayerOS, Subject: p, From: from[p], To: to[p], Decision: protocol.Never}
		var why string
		switch {
		case held[p]:
			why = reasonHeld(p)
		case phased[p]:
			why = reasonPhased
		default:
			why = reasonRemoval
			if d, ok := needs[p]; ok && held[d[0]] {
				why = reasonNeedsHeld(d[0], d[1])
			}
		}
		it.Reason = why
		res = append(res, protocol.SkippedItem{Item: it, Reason: why})
	}
	return res
}

// installedNames reads the installed versions of package names.
func (r *runner) installedNames(names []string) (map[string]pkgState, error) {
	pkgs := make([]host.PkgVersion, len(names))
	for i, n := range names {
		pkgs[i] = host.PkgVersion{Name: n}
	}
	return r.installed(pkgs)
}

// candidates returns the newest version apt knows for each package
// (apt-cache madison lists the newest first).
func (r *runner) candidates(pkgs []string) map[string]string {
	args := append(append([]string{}, host.AptNoCache...), "madison")
	out, _ := r.e.Runner.Run(r.ctx, "apt-cache", append(args, pkgs...)...)
	res := map[string]string{}
	for p, vs := range discover.ParseMadison(out) {
		if len(vs) > 0 {
			res[p] = vs[0]
		}
	}
	return res
}

// " libglib2.0-bin : Depends: libglib2.0-0t64 (= 2.80.0-6ubuntu3.2) but 2.80.0-6ubuntu3.1 is to be installed"
// Further dependencies of the same package follow on lines without "pkg :".
var unmetRe = regexp.MustCompile(`^\s*(?:(\S+) :)?\s*(?:Pre)?Depends: (\S+)(?: \([<>=]+ ([^)]+)\))?`)

// unmetDepends parses apt's "unmet dependencies" lines into package →
// {the package it needs, the version it needs}. The first unmet dependency
// of each package is kept.
func unmetDepends(s string) map[string][2]string {
	res := map[string][2]string{}
	cur := ""
	for _, line := range strings.Split(s, "\n") {
		m := unmetRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if m[1] != "" {
			cur = m[1]
		}
		if cur == "" {
			continue
		}
		if _, ok := res[cur]; !ok {
			res[cur] = [2]string{m[2], m[3]}
		}
	}
	return res
}
