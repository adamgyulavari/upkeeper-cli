package run

import "testing"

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
