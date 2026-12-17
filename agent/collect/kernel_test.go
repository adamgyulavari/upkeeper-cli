package collect

import "testing"

func TestKernelRelease(t *testing.T) {
	for pkg, want := range map[string]string{
		"linux-image-6.8.0-50-generic":          "6.8.0-50-generic",
		"linux-image-unsigned-6.8.0-50-generic": "6.8.0-50-generic",
		"linux-image-6.12.0-1-amd64":            "6.12.0-1-amd64",
		"linux-image-generic":                   "",
		"linux-modules-6.8.0-50-generic":        "",
	} {
		got, ok := KernelRelease(pkg)
		if got != want || ok != (want != "") {
			t.Errorf("KernelRelease(%q) = %q, %v; want %q", pkg, got, ok, want)
		}
	}
}
