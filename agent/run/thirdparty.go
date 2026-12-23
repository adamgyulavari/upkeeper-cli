package run

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/adamgyulavari/upkeeper-cli/agent/classify"
	"github.com/adamgyulavari/upkeeper-cli/agent/collect"
	"github.com/adamgyulavari/upkeeper-cli/agent/discover"
	"github.com/adamgyulavari/upkeeper-cli/agent/host"
	"github.com/adamgyulavari/upkeeper-cli/agent/versions"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// thirdPartyPkg is a pending package from a repository other than the
// distribution's own archive.
type thirdPartyPkg struct {
	name, to string
	label    string // apt's origin label ("Docker CE:noble"), if known
}

// thirdParty lists the pending packages that come from third-party
// repositories, one skipped line per repository naming its packages. An
// automatic run never installs them, so the record says so instead of
// leaving them out. They aren't counted as skipped work: this is a standing
// rule, like packages apt holds back.
//
// The packages are the upgrades apt names with a third-party origin, plus
// the kept-back ones leftBehind found to be third-party. The repository is
// read from apt-cache madison (read-only), falling back to apt's origin
// label.
//
// The map holds every package of each repository, by the line's subject: a
// long line doesn't name them all.
func (r *runner) thirdParty(kept []thirdPartyPkg) ([]protocol.SkippedItem, map[string][]string) {
	pkgs := map[string]thirdPartyPkg{}
	for _, u := range r.in.Apt.Upgrades {
		if src := classify.ThirdPartyOrigin(r.in.System, u.Origins); src != "" {
			pkgs[u.Package] = thirdPartyPkg{name: u.Package, to: u.To, label: originLabel(u.Origins, r.in.System)}
		}
	}
	for _, p := range kept {
		if _, ok := pkgs[p.name]; !ok {
			pkgs[p.name] = p
		}
	}
	if len(pkgs) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(pkgs))
	for n := range pkgs {
		names = append(names, n)
	}
	sort.Strings(names)
	repos := r.repositories(names, pkgs)

	byRepo := map[string][]string{}
	for _, n := range names {
		repo := repos[n]
		if repo == "" {
			repo = labelName(pkgs[n].label)
		}
		if repo == "" {
			repo = "unknown repository"
		}
		byRepo[repo] = append(byRepo[repo], n)
	}
	repoNames := make([]string, 0, len(byRepo))
	for repo := range byRepo {
		repoNames = append(repoNames, repo)
	}
	sort.Strings(repoNames)
	var res []protocol.SkippedItem
	for _, repo := range repoNames {
		why := repoLine(repo, byRepo[repo], classify.DistroName(r.in.System))
		it := protocol.Item{Layer: protocol.LayerOS, Subject: repo, Decision: protocol.Never, Reason: why}
		res = append(res, protocol.SkippedItem{Item: it, Reason: why})
	}
	return res, byRepo
}

// maxRepoLine is the most a repository line may take, in bytes. The control
// plane keeps 1000 bytes of a reason; staying well under keeps the closing
// sentence and the count of the packages left unnamed.
const maxRepoLine = 900

// repoLine is the skipped reason for one repository. It names its packages
// while the line stays within maxRepoLine, then says how many more there
// are: "… and 37 more".
func repoLine(repo string, names []string, distro string) string {
	head := fmt.Sprintf("From a third-party repository (%s): ", repo)
	tail := fmt.Sprintf(". upkeeper.sh only updates %s's own packages.", distro)
	line := head + strings.Join(names, ", ") + tail
	if len(line) <= maxRepoLine {
		return line
	}
	for n := len(names) - 1; n >= 1; n-- {
		more := fmt.Sprintf(" … and %d more", len(names)-n)
		line = head + strings.Join(names[:n], ", ") + more + tail
		if len(line) <= maxRepoLine {
			return line
		}
	}
	return head + fmt.Sprintf("%d packages", len(names)) + tail
}

// labelName is apt's origin label as a repository name, if it's plain text.
// The repository writes its label itself, so it gets the same kind of check
// as a URL host: letters, digits, spaces and ".-_:", at most 100 characters.
func labelName(label string) string {
	if label == "" || len(label) > 100 {
		return ""
	}
	for _, c := range label {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(" .-_:", c)) {
			return ""
		}
	}
	return label
}

// originLabel is the label of a package's first third-party origin
// ("Docker CE" from "Docker CE:noble").
func originLabel(origins []string, sys protocol.System) string {
	for _, o := range origins {
		if !classify.DistroOrigin(sys, o) {
			label, _, _ := strings.Cut(o, ":")
			return strings.TrimSpace(label)
		}
	}
	return ""
}

// repositories names the repository each package's pending version comes
// from, as apt-cache madison reports it.
func (r *runner) repositories(names []string, pkgs map[string]thirdPartyPkg) map[string]string {
	q := queryable(names)
	if len(q) == 0 {
		return map[string]string{}
	}
	args := append(append([]string{}, host.AptNoCache...), "madison")
	out, _ := r.e.Runner.Run(r.ctx, "apt-cache", append(args, q...)...)
	urls := madisonURLs(out)
	res := map[string]string{}
	for _, n := range q {
		var pick string
		for _, vu := range urls[n] {
			if pick == "" || vu[0] == pkgs[n].to {
				pick = vu[1]
			}
			if vu[0] == pkgs[n].to {
				break
			}
		}
		res[n] = repoName(pick)
	}
	return res
}

// madisonURLs parses apt-cache madison output into package → [version, URL]
// pairs, newest first.
func madisonURLs(out []byte) map[string][][2]string {
	res := map[string][][2]string{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "|")
		if len(f) < 3 {
			continue
		}
		pkg, ver := strings.TrimSpace(f[0]), strings.TrimSpace(f[1])
		src := strings.Fields(f[2])
		if pkg == "" || ver == "" || len(src) == 0 {
			continue
		}
		res[pkg] = append(res[pkg], [2]string{ver, src[0]})
	}
	return res
}

// sharedHosts serve many unrelated repositories; their first path part
// names the one ("packagecloud.io/dokku").
var sharedHosts = map[string]bool{
	"packagecloud.io": true, "ppa.launchpadcontent.net": true, "ppa.launchpad.net": true,
}

// repoName turns a repository URL into a short name people recognise:
// its host, plus the owner on shared hosts. "" if it isn't a URL.
func repoName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !validRepoText(u.Host) {
		return ""
	}
	name := strings.ToLower(u.Host)
	if sharedHosts[name] {
		if first, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/"); first != "" && validRepoText(first) {
			name += "/" + first
		}
	}
	return name
}

// validRepoText keeps repository names to plain host and path characters,
// so a strange sources entry can't put anything else into the record.
func validRepoText(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_:", c)) {
			return false
		}
	}
	return true
}

// keptThirdParty picks out the kept-back packages whose pending version
// apt's install simulation shows coming from a third-party repository.
// The simulation is the one leftBehind already runs; when it fails (a held
// dependency), no origins are known and the packages keep apt's reason.
func keptThirdParty(sys protocol.System, simOut []byte, names []string) map[string]thirdPartyPkg {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	res := map[string]thirdPartyPkg{}
	for _, u := range collect.ParseAptSim(simOut).Upgrades {
		if !want[u.Package] {
			continue
		}
		if classify.ThirdPartyOrigin(sys, u.Origins) != "" {
			res[u.Package] = thirdPartyPkg{name: u.Package, to: u.To, label: originLabel(u.Origins, sys)}
		}
	}
	return res
}

// dockerRepoPkgs picks out the kept-back Docker packages whose newest
// version comes from Docker's own repository. They can't go through the
// install simulation (the allowlist keeps Docker's packages out of apt
// installs), so madison's URL decides.
func (r *runner) dockerRepoPkgs(names []string) []thirdPartyPkg {
	q := queryable(names)
	if len(q) == 0 {
		return nil
	}
	args := append(append([]string{}, host.AptNoCache...), "madison")
	out, _ := r.e.Runner.Run(r.ctx, "apt-cache", append(args, q...)...)
	urls := madisonURLs(out)
	var res []thirdPartyPkg
	for _, n := range q {
		vs := urls[n]
		if len(vs) > 0 && strings.HasPrefix(vs[0][1], discover.DockerRepoBase+"/") {
			res = append(res, thirdPartyPkg{name: n, to: vs[0][0]})
		}
	}
	return res
}

// newerDocker says when the report also has a newer Docker version than
// this item's, which the record otherwise leaves out because only the
// approved update is listed: " 24.0.9 is the latest 24.0 release; 29.10.1
// is available too."
func (r *runner) newerDocker(it protocol.Item) string {
	cur, ok := versions.ParseVersion(it.To)
	if !ok || len(cur.Nums) < 2 || cur.Suffix != "" {
		return ""
	}
	var best versions.Tag
	bestTo := ""
	for _, o := range r.report.Items {
		if o.Layer != protocol.LayerDocker || o.Subject != it.Subject || o.To == it.To {
			continue
		}
		t, ok := versions.ParseVersion(o.To)
		if !ok || versions.Compare(t, cur) <= 0 {
			continue
		}
		if bestTo == "" || versions.Compare(t, best) > 0 {
			best, bestTo = t, o.To
		}
	}
	if bestTo == "" {
		return ""
	}
	return fmt.Sprintf(" %s is the latest %d.%d release; %s is available too.", it.To, cur.Nums[0], cur.Nums[1], bestTo)
}
