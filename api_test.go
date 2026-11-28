package credon_test

// api_test.go — what an application can see of credon. The application packages are package credon, credontest and
// conformance; the protocol is package wire, which credontest's and conformance's signatures name; the connection is
// internal/rpc, which Go refuses to import from another module. This test holds two rules:
//
//   - THE SURFACE IS A REVIEWED FILE: every exported declaration of the public packages and of wire, without comments
//     or bodies, is testdata/api.txt. A change to what applications can see is a diff of that file, rewritten only on
//     purpose (go test . -run TestThePublicAPI -update-api).
//   - NO INTERNAL TYPE IN A PUBLIC SIGNATURE: no exported declaration names a type of internal/*, which an
//     application could not name.

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateAPI = flag.Bool("update-api", false, "rewrite testdata/api.txt from the public packages")

// publicPackages are the packages whose exported declarations are the surface, by directory and import path.
var publicPackages = []struct{ dir, path string }{
	{".", "github.com/nnicora/credon"},
	{"credontest", "github.com/nnicora/credon/credontest"},
	{"conformance", "github.com/nnicora/credon/conformance"},
	{"wire", "github.com/nnicora/credon/wire"},
}

func parsePublic(t *testing.T, dir, path string) (*token.FileSet, []*ast.File, *doc.Package) {
	t.Helper()
	fset := token.NewFileSet()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	p, err := doc.NewFromFiles(fset, files, path)
	if err != nil {
		t.Fatal(err)
	}
	return fset, files, p
}

func render(t *testing.T, fset *token.FileSet, node ast.Node) string {
	t.Helper()
	var b bytes.Buffer
	if err := (&printer.Config{Mode: printer.TabIndent | printer.UseSpaces, Tabwidth: 8}).Fprint(&b, fset, node); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// stripDoc removes the comments a declaration carries and a function's body, and the unexported fields of a struct.
func stripDoc(n ast.Node) {
	ast.Inspect(n, func(x ast.Node) bool {
		switch x := x.(type) {
		case *ast.GenDecl:
			x.Doc = nil
		case *ast.FuncDecl:
			x.Doc, x.Body = nil, nil
		case *ast.Field:
			x.Doc, x.Comment = nil, nil
		case *ast.ValueSpec:
			x.Doc, x.Comment = nil, nil
		case *ast.TypeSpec:
			x.Doc, x.Comment = nil, nil
		}
		return true
	})
}

func surface(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	for _, pp := range publicPackages {
		fset, _, p := parsePublic(t, pp.dir, pp.path)
		fmt.Fprintf(&out, "package %s // %s\n\n", p.Name, pp.path)
		var decls []ast.Node
		for _, v := range p.Consts {
			decls = append(decls, v.Decl)
		}
		for _, v := range p.Vars {
			decls = append(decls, v.Decl)
		}
		for _, f := range p.Funcs {
			decls = append(decls, f.Decl)
		}
		for _, ty := range p.Types {
			decls = append(decls, ty.Decl)
			for _, v := range ty.Consts {
				decls = append(decls, v.Decl)
			}
			for _, v := range ty.Vars {
				decls = append(decls, v.Decl)
			}
			for _, f := range ty.Funcs {
				decls = append(decls, f.Decl)
			}
			for _, f := range ty.Methods {
				decls = append(decls, f.Decl)
			}
		}
		for _, d := range decls {
			stripDoc(d)
			out.WriteString(render(t, fset, d))
			out.WriteString("\n")
		}
		out.WriteString("\n")
	}
	return out.String()
}

func TestThePublicAPI(t *testing.T) {
	got := surface(t)
	if strings.Contains(got, "rpc.") || strings.Contains(got, "/internal/") {
		t.Fatal("a public declaration names an internal type")
	}
	const file = "testdata/api.txt"
	if *updateAPI {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (write it with -update-api)", err)
	}
	if string(want) != got {
		t.Fatalf("the public API is not %s: review the change, then rewrite it with "+
			"go test . -run TestThePublicAPI -update-api", file)
	}
}
