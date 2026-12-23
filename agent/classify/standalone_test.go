package classify

import (
	"testing"
	"time"

	"github.com/adamgyulavari/upkeeper-cli/agent/collect"
	"github.com/adamgyulavari/upkeeper-cli/agent/discover"
	"github.com/adamgyulavari/upkeeper-cli/agent/registry"
	"github.com/adamgyulavari/upkeeper-cli/agent/versions"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// Containers outside a Compose project are never updated by the run, so the
// report must not rate their images auto (it would promise an update and an
// undo that never happen). Young and old images get the same reason.
func TestStandaloneImagesAreNeverAuto(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	ups := map[string]discover.ImageUpdate{
		"patch, old": {FromTag: "16.4", ToTag: "16.6", Change: versions.Patch, FirstSeen: now.Add(-30 * 24 * time.Hour)},
		"patch, new": {FromTag: "16.4", ToTag: "16.6", Change: versions.Patch, FirstSeen: now.Add(-time.Hour)},
		"same tag":   {FromTag: "16.4", ToTag: "16.4", NewDigest: true, FromDigest: "sha256:aa", ToDigest: "sha256:bb", FirstSeen: now.Add(-30 * 24 * time.Hour)},
		"minor, old": {FromTag: "16.4.1", ToTag: "16.5.0", Change: versions.Minor, FirstSeen: now.Add(-30 * 24 * time.Hour)},
	}
	for name, u := range ups {
		t.Run(name, func(t *testing.T) {
			in := base()
			in.Settings = Settings{MinReleaseAge: DefaultMinReleaseAge, Now: func() time.Time { return now }}
			image := "postgres:" + u.FromTag
			ref, err := registry.ParseRef(image)
			key := collect.StandaloneProject + "/dokku.postgres.db"
			in.Projects = append(in.Projects, protocol.Project{Name: collect.StandaloneProject,
				Services: []protocol.Service{{Name: "dokku.postgres.db", Image: image, RestartPolicy: "always"}}})
			in.DockerFacts.Services[key] = collect.ServiceFacts{Ref: ref, RefErr: err}
			u.Project, u.Service = collect.StandaloneProject, "dokku.postgres.db"
			in.Images = append(in.Images, u)
			items := Items(in)
			var got []protocol.Item
			for _, it := range items {
				if it.Layer == protocol.LayerImage {
					got = append(got, it)
				}
			}
			if len(got) != 1 {
				t.Fatalf("want one image item:\n%s", dump(items))
			}
			if got[0].Decision != protocol.Never || got[0].Reason != collect.StandaloneReason {
				t.Errorf("got %s: %s", got[0].Decision, got[0].Reason)
			}
			checkVoice(t, items)
		})
	}
}

// A Compose service with the same update stays auto.
func TestComposeImageStillAuto(t *testing.T) {
	in := withService(base(), "redis:7.4.1", nil, "", discover.ImageUpdate{FromTag: "7.4.1", ToTag: "7.4.2", Change: versions.Patch})
	if it := Items(in)[0]; it.Decision != protocol.Auto {
		t.Fatalf("%s", dump([]protocol.Item{it}))
	}
}
