package run

import (
	"fmt"
	"strings"

	"github.com/adamgyulavari/upkeeper-cli/agent/classify"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// pkgCount is "43 packages, 5 of them for the kernel": the OS step counts
// apt packages, and the kernel item is several of them.
func pkgCount(names []string) string {
	k := 0
	for _, n := range names {
		if classify.IsKernelPackage(n) {
			k++
		}
	}
	s := plural(len(names), "package", "packages")
	switch {
	case k == 0:
		return s
	case len(names) == 1:
		return "1 kernel package"
	case k == len(names):
		return s + ", all for the kernel"
	}
	return fmt.Sprintf("%s, %d of them for the kernel", s, k)
}

// changesPhrase is "9 packages and 1 image", "a new kernel", "" for nothing.
func changesPhrase(items []protocol.Item) string {
	pk, img, kernel := 0, 0, false
	for _, it := range items {
		switch it.Layer {
		case protocol.LayerOS:
			pk++
		case protocol.LayerKernel:
			kernel = true
		case protocol.LayerImage:
			img++
		}
	}
	var parts []string
	if pk > 0 {
		parts = append(parts, plural(pk, "package", "packages"))
	}
	if kernel {
		parts = append(parts, "the kernel")
	}
	if img > 0 {
		parts = append(parts, plural(img, "image", "images"))
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}

func shortService(subject string) string {
	if i := strings.LastIndex(subject, "/"); i >= 0 {
		return subject[i+1:]
	}
	return subject
}

func shortVersion(v string) string {
	if tag, _, ok := strings.Cut(v, "@"); ok {
		return tag
	}
	return v
}

// staying says how many pending updates a standing rule leaves alone, so a
// clean run doesn't read as "fully up to date". "" if there are none.
func (r *runner) staying() string {
	switch n := len(r.standing); n {
	case 0:
		return ""
	case 1:
		return "1 update stays as it is; the run record says why."
	default:
		return fmt.Sprintf("%d updates stay as they are; the run record says why.", n)
	}
}

// summary is the few plain sentences for the run record and emails. A
// stopped run's says only why it stopped.
func (r *runner) summary() string {
	res := r.res
	healthy := fmt.Sprintf("All %s healthy.", plural(r.lastRunning, "container", "containers"))
	if r.lastRunning == 0 {
		healthy = ""
	}
	join := func(ss ...string) string {
		var out []string
		for _, s := range ss {
			if s != "" {
				out = append(out, s)
			}
		}
		return strings.Join(out, " ")
	}
	kernel := ""
	if r.kernel && !r.dry && len(res.Applied) > 0 {
		kernel = "The new kernel takes effect after the next reboot."
	}
	stay := r.staying()
	nothing := "Nothing to update."
	if stay != "" {
		nothing = "Nothing to update automatically."
	}
	switch {
	case r.stopped && r.dry:
		return "Dry run stopped: " + lowerFirst(firstSentence(res.FrozenReason)) + " Nothing was changed."
	case r.stopped:
		return "Stopped: " + lowerFirst(firstSentence(res.FrozenReason)) + " The server is frozen until you unfreeze it."
	case r.dry:
		if c := changesPhrase(res.Applied); c != "" {
			return join("Dry run: would update "+c+".", stay, "Nothing was changed.")
		}
		return join("Dry run: "+lowerFirst(nothing), stay, "Nothing was changed.")
	case len(r.undone) > 0:
		var parts []string
		for _, u := range r.undone {
			from := shortVersion(u.from)
			to := shortVersion(u.to)
			if from == to || from == "" {
				parts = append(parts, fmt.Sprintf("The new %s image (%s) didn't come back healthy, so the previous one is running again.", u.name, to))
			} else {
				parts = append(parts, fmt.Sprintf("%s %s didn't come back healthy, so %s is running again.", u.name, to, from))
			}
			if u.data {
				parts = append(parts, fmt.Sprintf("The new version ran on %s's data for a few minutes; any changes it made to that data stay.", u.name))
			}
		}
		rest := "Nothing else changed."
		if c := changesPhrase(res.Applied); c != "" {
			rest = "Updated " + c + "."
		}
		return join(strings.Join(parts, " "), rest, kernel, stay)
	}
	c := changesPhrase(res.Applied)
	if c == "" {
		if r.approvedSkipped > 0 {
			return join(fmt.Sprintf("Nothing was updated; %s skipped (see the run record).", plural(r.approvedSkipped, "approved update was", "approved updates were")), healthy, stay)
		}
		return join(nothing, healthy, stay)
	}
	out := join("Updated "+c+".", healthy, kernel)
	if r.approvedSkipped > 0 {
		out = join(out, fmt.Sprintf("%s skipped; see the run record.", plural(r.approvedSkipped, "approved update was", "approved updates were")))
	}
	return join(out, stay)
}
