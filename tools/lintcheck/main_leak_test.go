package main

import (
	"go/ast"
	"path/filepath"
	"testing"

	"github.com/djylb/holepunch/internal/goroutines"
)

func TestMain(m *testing.M) {
	goroutines.VerifyTestMain(m)
}

// Every module uses the same exit-time leak check, including command packages.
func TestPackageLeakChecks(t *testing.T) {
	wd, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	root, err := findModuleRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, filepath.Join(root, "standalone"), filepath.Join(root, "quicpath")} {
		m, err := loadModule(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range m.pkgs {
			if len(p.tests) > 0 && !checksLeaks(p) {
				t.Errorf("%s has tests without a TestMain leak check", p.path)
			}
		}
	}
}

func checksLeaks(p *pkg) bool {
	for _, f := range p.tests {
		for _, decl := range f.ast.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "TestMain" {
				continue
			}
			for call := range ast.Preorder(fn.Body) {
				expr, ok := call.(*ast.CallExpr)
				if !ok {
					continue
				}
				switch name := expr.Fun.(type) {
				case *ast.Ident:
					if name.Name == "VerifyTestMain" && p.rel == "internal/goroutines" {
						return true
					}
				case *ast.SelectorExpr:
					if pkgName, ok := name.X.(*ast.Ident); ok && name.Sel.Name == "VerifyTestMain" {
						switch f.imports[pkgName.Name] {
						case "github.com/djylb/holepunch/internal/goroutines", "github.com/djylb/holepunch/holepunchtest":
							return true
						}
					}
				}
			}
		}
	}
	return false
}
