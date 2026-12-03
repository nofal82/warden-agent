package ipc_test

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenImports are network-service packages the agent's IPC client
// never imports.
var forbiddenImports = map[string]bool{
	"net/http":               true,
	"net/rpc":                true,
	"crypto/tls":             true,
	"google.golang.org/grpc": true,
}

// AC23, R8, R47, package doc: a source scan of the non-test files finds
// no request type but STATUS, EXECUTE and INSTALL_MANIFEST, no executor
// import, no network-service import and no listener.
func TestSourceScan(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[int64]bool{0x01: true, 0x02: true, 0x05: true}
	scanned := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) //nolint:gosec // package source files
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(p, "github.com/nofal82/warden-agent/internal/executor") ||
				strings.HasPrefix(p, "github.com/nofal82/warden-agent/cmd/") || forbiddenImports[p] {
				t.Errorf("%s imports %s", name, p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := n.X.(*ast.Ident); ok {
					switch id.Name + "." + n.Sel.Name {
					case "net.Listen", "net.ListenUnix", "net.ListenPacket", "net.ListenUnixgram",
						"unix.Listen", "unix.Bind", "syscall.Listen", "syscall.Bind":
						t.Errorf("%s: %s.%s at %v", name, id.Name, n.Sel.Name, fset.Position(n.Pos()))
					}
				}
			case *ast.ValueSpec:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "Type" {
					for _, v := range n.Values {
						checkTypeValue(t, fset, v, allowed)
					}
				}
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "Type" && len(n.Args) == 1 {
					checkTypeValue(t, fset, n.Args[0], allowed)
				}
			}
			return true
		})
	}
	if scanned == 0 {
		t.Fatal("no source files scanned")
	}
}

// checkTypeValue flags a constant request Type outside the M2 set. A
// non-literal expression cannot be evaluated here and is left to review.
func checkTypeValue(t *testing.T, fset *token.FileSet, e ast.Expr, allowed map[int64]bool) {
	t.Helper()
	tv, err := types.Eval(fset, nil, token.NoPos, types.ExprString(e))
	if err != nil || tv.Value == nil {
		return
	}
	v, ok := constant.Int64Val(tv.Value)
	if !ok || !allowed[v] {
		t.Errorf("request Type value %s at %v is outside the M2 set 0x01, 0x02, 0x05", types.ExprString(e), fset.Position(e.Pos()))
	}
}
