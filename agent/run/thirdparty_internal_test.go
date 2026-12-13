package run

import (
	"fmt"
	"strings"
	"testing"
)

func TestRepoName(t *testing.T) {
	for raw, want := range map[string]string{
		"https://download.docker.com/linux/ubuntu":           "download.docker.com",
		"https://packagecloud.io/dokku/dokku/ubuntu/":        "packagecloud.io/dokku",
		"https://ppa.launchpadcontent.net/ondrej/php/ubuntu": "ppa.launchpadcontent.net/ondrej",
		"http://PPA.launchpad.net/deadsnakes/ppa/ubuntu":     "ppa.launchpad.net/deadsnakes",
		"https://packagecloud.io/":                           "packagecloud.io",
		"https://packagecloud.io/a%3Cb%3E/x":                 "packagecloud.io",
		"file:/var/cache/local-repo":                         "",
		"not a url":                                          "",
		"https://user@exa<mple.com/x":                        "",
		"http://deb.example.org:8080/debian":                 "deb.example.org:8080",
	} {
		if got := repoName(raw); got != want {
			t.Errorf("repoName(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestMadisonURLs(t *testing.T) {
	out := []byte(" docker-ce | 5:29.1.0-1~ubuntu.24.04~noble | https://download.docker.com/linux/ubuntu noble/stable amd64 Packages\n" +
		" docker-ce | 5:28.3.3-1~ubuntu.24.04~noble | https://download.docker.com/linux/ubuntu noble/stable amd64 Packages\n" +
		"   docker.io | 24.0.7-0ubuntu4 | http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages\n" +
		"garbage\n")
	got := madisonURLs(out)
	if len(got["docker-ce"]) != 2 || got["docker-ce"][0] != [2]string{"5:29.1.0-1~ubuntu.24.04~noble", "https://download.docker.com/linux/ubuntu"} {
		t.Errorf("%v", got["docker-ce"])
	}
	if got["docker.io"][0][1] != "http://archive.ubuntu.com/ubuntu" {
		t.Errorf("%v", got["docker.io"])
	}
}

func TestRepoLineCapsLongRepositories(t *testing.T) {
	var names []string
	for i := 0; i < 80; i++ {
		names = append(names, fmt.Sprintf("php8.%d-extension%02d", i%4, i))
	}
	line := repoLine("ppa.launchpadcontent.net/ondrej", names, "Ubuntu")
	if len(line) > maxRepoLine {
		t.Fatalf("line is %d bytes, want at most %d: %q", len(line), maxRepoLine, line)
	}
	if !strings.HasPrefix(line, "From a third-party repository (ppa.launchpadcontent.net/ondrej): php8.0-extension00, ") ||
		!strings.HasSuffix(line, ". upkeeper.sh only updates Ubuntu's own packages.") {
		t.Fatalf("line lost its start or end: %q", line)
	}
	var more int
	i := strings.Index(line, " … and ")
	if i < 0 {
		t.Fatalf("no count of the packages left out: %q", line)
	}
	if _, err := fmt.Sscanf(line[i+len(" … and "):], "%d more", &more); err != nil {
		t.Fatalf("count: %v in %q", err, line)
	}
	named := strings.Split(line[len("From a third-party repository (ppa.launchpadcontent.net/ondrej): "):i], ", ")
	if len(named)+more != len(names) {
		t.Errorf("%d named + %d more, want %d in all", len(named), more, len(names))
	}
	for j, n := range named {
		if n != names[j] {
			t.Errorf("named[%d] = %q, want %q (cut mid-name?)", j, n, names[j])
		}
	}

	short := repoLine("download.docker.com", []string{"containerd.io", "docker-ce-cli"}, "Ubuntu")
	if short != "From a third-party repository (download.docker.com): containerd.io, docker-ce-cli. upkeeper.sh only updates Ubuntu's own packages." {
		t.Errorf("short line changed: %q", short)
	}
}

func TestLabelName(t *testing.T) {
	for label, want := range map[string]string{
		"Docker CE":              "Docker CE",
		"LP-PPA-ondrej-php":      "LP-PPA-ondrej-php",
		"packagecloud.io/dokku":  "",
		"Evil <b>repo</b>":       "",
		"line\nbreak":            "",
		"Ünïcode":                "",
		strings.Repeat("a", 101): "",
		"":                       "",
	} {
		if got := labelName(label); got != want {
			t.Errorf("labelName(%q) = %q, want %q", label, got, want)
		}
	}
}
