package lineage

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestReadersOfCurrentFields lists every use, outside tests, of a field
// called Verification, Signer, Checks or SignedAt, by function. The four of an
// Evidence hold what the import stored: the ones that hold now are those of
// Evidence.Current, and a reader that forgets it works with a status that a
// later check has replaced. So a new use fails here until someone has looked
// at it: read Current, unless it is another type's field or the stored value
// is what is meant, then change testdata/current-readers.txt to what the
// test prints.
func TestReadersOfCurrentFields(t *testing.T) {
	got := map[string]int{}
	root := filepath.Join("..", "..")
	for _, dir := range []string{"pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				name := "(declaration)"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					if s, ok := n.(*ast.SelectorExpr); ok {
						switch s.Sel.Name {
						case "Verification", "Signer", "Checks", "SignedAt":
							// lineage.Verification and lineage.Checks are types.
							if x, ok := s.X.(*ast.Ident); !ok || x.Name != "lineage" {
								got[filepath.ToSlash(rel)+" "+name]++
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]int{}
	f, err := os.Open("testdata/current-readers.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			var file, name string
			var n int
			if _, err := fmt.Sscan(line, &file, &name, &n); err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			want[file+" "+name] = n
		}
	}
	all := maps.Clone(got)
	maps.Copy(all, want)
	for _, k := range slices.Sorted(maps.Keys(all)) {
		if got[k] != want[k] {
			t.Errorf("%s %d (the list says %d)", k, got[k], want[k])
		}
	}
}
