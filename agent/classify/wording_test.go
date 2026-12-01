package classify

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Supervised runs don't exist yet (they arrive in a later release), so no
// text shown to users may promise one. This scans the string literals of the
// packages that write reasons and risk messages.
func TestNoUserTextPromisesSupervisedRun(t *testing.T) {
	var files []string
	for _, pattern := range []string{"*.go", "../run/*.go"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if ok && lit.Kind == token.STRING && strings.Contains(strings.ToLower(lit.Value), "supervised run") {
				t.Errorf("%s: user-facing text mentions a supervised run: %s", fset.Position(lit.Pos()), lit.Value)
			}
			return true
		})
	}
	if checked < 3 {
		t.Fatalf("scanned only %d files; the globs are wrong", checked)
	}
}
