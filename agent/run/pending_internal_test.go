package run

import (
	"reflect"
	"testing"
)

func TestUnmetDepends(t *testing.T) {
	out := `Reading package lists...
Building dependency tree...
Reading state information...
Some packages could not be installed. This may mean that you have
requested an impossible situation or if you are using the unstable
distribution that some required packages have not yet been created
or been moved out of Incoming.
The following information may help to resolve the situation:

The following packages have unmet dependencies:
 gir1.2-glib-2.0 : Depends: libglib2.0-0t64 (= 2.80.0-6ubuntu3.2) but 2.80.0-6ubuntu3.1 is to be installed
 libglib2.0-bin : Depends: libglib2.0-0t64 (= 2.80.0-6ubuntu3.2) but 2.80.0-6ubuntu3.1 is to be installed
                  Depends: libglib2.0-data (>= 2.80.0-6ubuntu3.2) but it is not going to be installed
 foo : PreDepends: libbar
E: Unable to correct problems, you have held broken packages.
`
	got := unmetDepends(out)
	want := map[string][2]string{
		"gir1.2-glib-2.0": {"libglib2.0-0t64", "2.80.0-6ubuntu3.2"},
		"libglib2.0-bin":  {"libglib2.0-0t64", "2.80.0-6ubuntu3.2"},
		"foo":             {"libbar", ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if reasonNeedsHeld("libbar", "") != "Needs a newer libbar, which is held." {
		t.Error(reasonNeedsHeld("libbar", ""))
	}
}
