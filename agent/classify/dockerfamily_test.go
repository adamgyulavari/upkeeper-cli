package classify

import (
	"sort"
	"strings"
	"testing"

	"github.com/adamgyulavari/upkeeper-cli/agent/collect"
	"github.com/adamgyulavari/upkeeper-cli/agent/host"
	"github.com/adamgyulavari/upkeeper-cli/protocol"
)

// Compose v1 (docker-compose) comes from Ubuntu's own archive. The apt step
// refuses it as Docker's, so the classifier must not rate it as an OS package.
func TestComposeV1GoesToDockerLayer(t *testing.T) {
	in := withDocker(base(), "28.3.3", "28.3.3", "28.3.3")
	in.Apt = apt(
		collect.AptUpgrade{Package: "openssl", From: "3.0.13-0ubuntu3.4", To: "3.0.13-0ubuntu3.5", Security: true},
		collect.AptUpgrade{Package: "docker-compose", From: "1.29.2-6ubuntu1", To: "1.29.2-6ubuntu1.1", Security: true},
	)
	items := Items(in)
	var found bool
	for _, it := range items {
		if it.Subject != "docker-compose" {
			continue
		}
		found = true
		if it.Layer != protocol.LayerDocker {
			t.Errorf("docker-compose is in layer %q, want %q: %+v", it.Layer, protocol.LayerDocker, it)
		}
	}
	if !found {
		t.Fatalf("docker-compose update missing from the items: %+v", items)
	}
}

// Every package the apt step refuses as Docker's stays out of the OS layer,
// whether it has an update or is held.
func TestDockerFamilyNeverAnOSItem(t *testing.T) {
	names := []string{"docker-ce-foo", "moby-buildx"}
	for p := range host.DockerFamily {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		in := withDocker(base(), "28.3.3", "28.3.3", "28.3.3")
		in.Apt = apt(collect.AptUpgrade{Package: p, From: "1.0.0-1", To: "1.0.1-1"})
		in.Packages.Held = []string{p}
		for _, it := range Items(in) {
			if it.Layer == protocol.LayerOS {
				t.Errorf("%s: classified as an OS package: %+v", p, it)
			}
		}
	}
}

func TestDockerGroupOf(t *testing.T) {
	for pkg, want := range map[string]dockerGroup{
		"docker-ce": dockerEngine, "docker.io": dockerEngine, "moby-engine": dockerEngine,
		"docker-compose-plugin": dockerCompose, "docker-compose-v2": dockerCompose,
		"docker-compose": dockerAux, "containerd.io": dockerAux, "runc": dockerAux, "docker-ce-foo": dockerAux,
		"openssl": notDocker, "docker-doc": notDocker,
	} {
		if got := dockerGroupOf(pkg); got != want {
			t.Errorf("dockerGroupOf(%q) = %d, want %d", pkg, got, want)
		}
	}
}

// Compose v1 has its own reason: it doesn't come with Docker Engine, and
// upkeeper.sh never updates it, so it isn't auto.
func TestComposeV1Reason(t *testing.T) {
	in := withDocker(base(), "28.3.3", "28.3.3", "28.3.3")
	in.Apt = apt(collect.AptUpgrade{Package: "docker-compose", From: "1.29.2-6ubuntu1", To: "1.29.2-6ubuntu1.1", Security: true})
	items := Items(in)
	for _, it := range items {
		if it.Subject != "docker-compose" {
			continue
		}
		if it.Decision == protocol.Auto {
			t.Errorf("Compose v1 is auto, but no run updates it: %+v", it)
		}
		if strings.Contains(it.Reason, "Docker Engine") || !strings.Contains(it.Reason, "Compose v1") {
			t.Errorf("Compose v1 reason: %s", it.Reason)
		}
		checkVoice(t, items)
		return
	}
	t.Fatalf("docker-compose missing: %s", dump(items))
}
