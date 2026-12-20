// Command execcheck is the CI AST check for exec program arguments (Go
// reviewer round 6, item 24; CLAUDE.md "Forbidden").
//
// The text rules (check_rules.py, guard_code.py) only see characters; this
// check reads the syntax tree so a program cannot be smuggled past them.
// It fails when:
//
//   - the exec package's Command or CommandContext (whatever the import
//     is named) is called with a program that is not an allow-listed package-level
//     constant of internal/executor/primitives, or the Path field of the
//     Binary receiver in that package's own method;
//   - any argument of such a call contains a + (concatenation);
//   - a non-test Binary{...} literal sets Path to anything but an
//     allow-listed constant, or is positional, or contains a +;
//   - Command or CommandContext is used other than as the function of a
//     direct call (a value, an alias), the exec package's Cmd type is
//     named anywhere (literal, alias, variable, parameter or result type), or a
//     .Path field is assigned in non-test primitives code;
//   - the exec package is imported outside internal/executor/primitives,
//     or dot-imported anywhere;
//   - an allow-listed constant is missing, not a plain string literal, or
//     its value differs from .claude/hooks/policy.json exec_programs.
//
// Test files of the primitives package may build Binary values from test
// paths: they never link into a shipped binary (the R8 tests need it).
//
// Usage: go run ./.github/scripts/execcheck [repo root]
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	primDir    = "internal/executor/primitives"
	primImport = "github.com/nofal82/warden-agent/" + primDir
	// The one place the exec import path is spelled from parts: a single
	// literal would trip the text import rule this check backs up.
	// check_rules.py exempts this file from the fragment rule only.
	execPath = "os/" + "exec"
)

type policy struct {
	ExecPrograms map[string]string `json:"exec_programs"`
}

type checker struct {
	fset     *token.FileSet
	allowed  map[string]string // constant name -> absolute program path
	consts   map[string]string // primitives package-level string constants
	problems []string
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	problems, err := run(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "execcheck:", err)
		os.Exit(2)
	}
	for _, p := range problems {
		fmt.Println("EXEC VIOLATION:", p)
	}
	if len(problems) > 0 {
		fmt.Printf("\n%d violation(s). exec programs must be allow-listed constants (CLAUDE.md, Forbidden).\n", len(problems))
		os.Exit(1)
	}
	fmt.Println("execcheck: no violations")
}

func run(root string) ([]string, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open repository: %w", err)
	}
	defer func() { _ = r.Close() }()
	raw, err := r.ReadFile(".claude/hooks/policy.json")
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	var pol policy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	c := &checker{fset: token.NewFileSet(), allowed: pol.ExecPrograms, consts: map[string]string{}}
	files, err := c.parseAll(r)
	if err != nil {
		return nil, err
	}
	c.collectConsts(files)
	c.checkAllowList()
	for _, rel := range sortedKeys(files) {
		c.checkFile(rel, files[rel])
	}
	return c.problems, nil
}

func (c *checker) parseAll(r *os.Root) (map[string]*ast.File, error) {
	files := map[string]*ast.File{}
	err := fs.WalkDir(r.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		src, err := r.ReadFile(rel)
		if err != nil {
			return fmt.Errorf("read %s: %w", rel, err)
		}
		f, err := parser.ParseFile(c.fset, rel, src, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		files[rel] = f
		return nil
	})
	return files, err
}

func inPrim(rel string) bool { return path.Dir(rel) == primDir }

func isTest(rel string) bool { return strings.HasSuffix(rel, "_test.go") }

// collectConsts records the primitives package's top-level string
// constants that are a single plain literal (no expression).
func (c *checker) collectConsts(files map[string]*ast.File) {
	for rel, f := range files {
		if !inPrim(rel) || isTest(rel) {
			continue
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
						if v, err := strconv.Unquote(bl.Value); err == nil {
							c.consts[n.Name] = v
						}
					}
				}
			}
		}
	}
}

func (c *checker) checkAllowList() {
	if len(c.allowed) == 0 {
		c.add("policy.json: exec_programs is empty; the executor's programs must be listed")
	}
	for _, name := range sortedKeys(c.allowed) {
		want := c.allowed[name]
		got, ok := c.consts[name]
		switch {
		case !path.IsAbs(want) || path.Clean(want) != want:
			c.add(fmt.Sprintf("policy.json: exec_programs[%s] = %q is not a clean absolute path", name, want))
		case !ok:
			c.add(fmt.Sprintf("%s: allow-listed constant %s is not a plain package-level string literal", primDir, name))
		case got != want:
			c.add(fmt.Sprintf("%s: constant %s = %q, policy.json says %q", primDir, name, got, want))
		}
	}
}

func (c *checker) add(p string) { c.problems = append(c.problems, p) }

func (c *checker) addAt(pos token.Pos, msg string) {
	p := c.fset.Position(pos)
	c.add(fmt.Sprintf("%s:%d: %s", p.Filename, p.Line, msg))
}

// importNames returns the local names of os/exec and of the primitives
// package in f.
func (c *checker) importNames(rel string, f *ast.File) (execName, primName string) {
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := ""
		if imp.Name != nil {
			local = imp.Name.Name
		}
		switch path {
		case execPath:
			if !inPrim(rel) {
				c.addAt(imp.Pos(), "the exec package is imported outside "+primDir)
			}
			if local == "." {
				c.addAt(imp.Pos(), "the exec package is dot-imported")
			}
			execName = "exec"
			if local != "" {
				execName = local
			}
		case primImport:
			primName = "primitives"
			if local != "" {
				primName = local
			}
		}
	}
	return execName, primName
}

func (c *checker) checkFile(rel string, f *ast.File) {
	execName, primName := c.importNames(rel, f)
	prodPrim := inPrim(rel) && !isTest(rel)
	for _, decl := range f.Decls {
		recv := ""
		if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv != nil && len(fd.Recv.List) == 1 &&
			len(fd.Recv.List[0].Names) == 1 && typeName(fd.Recv.List[0].Type) == "Binary" && inPrim(rel) {
			recv = fd.Recv.List[0].Names[0].Name
		}
		local := localNames(decl)
		called := directCalls(decl)
		ast.Inspect(decl, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				// Round 6 item 24, fix 2: Command(Context) only as a direct
				// call (never a value, so the program check always sees the
				// call), and the Cmd type never named at all. (Comments here
				// avoid the dotted names: the text rules would match them.)
				if execName != "" && isSel(n, execName, "Command", "CommandContext") && !called[n] {
					c.addAt(n.Pos(), "exec."+n.Sel.Name+" used as a value; call it directly with an allow-listed constant")
				}
				if execName != "" && isSel(n, execName, "Cmd") {
					c.addAt(n.Pos(), "the exec Cmd type is named; nothing may build or hold one by its type")
				}
			case *ast.CallExpr:
				if execName != "" && isSel(n.Fun, execName, "Command", "CommandContext") {
					c.checkExecCall(n, recv, rel, local)
				}
			case *ast.CompositeLit:
				if isTest(rel) {
					return true
				}
				if inPrim(rel) && isIdent(n.Type, "Binary") {
					c.checkBinaryLit(n, "", local)
				} else if primName != "" && isSel(n.Type, primName, "Binary") {
					c.checkBinaryLit(n, primName, local)
				}
			case *ast.AssignStmt:
				if prodPrim {
					for _, lhs := range n.Lhs {
						if se, ok := lhs.(*ast.SelectorExpr); ok && se.Sel.Name == "Path" {
							c.addAt(n.Pos(), "a .Path field is assigned; programs are fixed at construction")
						}
					}
				}
			}
			return true
		})
	}
}

func (c *checker) checkExecCall(call *ast.CallExpr, recv, rel string, local map[string]bool) {
	if hasConcat(call.Args) {
		c.addAt(call.Pos(), "concatenation inside an exec call")
	}
	i := 0
	if sel := call.Fun.(*ast.SelectorExpr); sel.Sel.Name == "CommandContext" {
		i = 1
	}
	if len(call.Args) <= i {
		c.addAt(call.Pos(), "exec call without a program")
		return
	}
	prog := call.Args[i]
	if recv != "" && !isTest(rel) {
		if se, ok := prog.(*ast.SelectorExpr); ok && isIdent(se.X, recv) && se.Sel.Name == "Path" {
			return // Binary.Path: every non-test Binary literal is checked
		}
	}
	if !c.allowedConst(prog, "", local) {
		c.addAt(prog.Pos(), "exec program is not an allow-listed package-level constant")
	}
}

func (c *checker) checkBinaryLit(lit *ast.CompositeLit, qual string, local map[string]bool) {
	if hasConcat(lit.Elts) {
		c.addAt(lit.Pos(), "concatenation inside a Binary literal")
	}
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			c.addAt(lit.Pos(), "positional Binary literal; name the Path field")
			return
		}
		if isIdent(kv.Key, "Path") && !c.allowedConst(kv.Value, qual, local) {
			c.addAt(kv.Value.Pos(), "Binary.Path is not an allow-listed package-level constant")
		}
	}
}

// allowedConst: an unqualified identifier (qual "") inside primitives, or
// qual.Name elsewhere, naming an allow-listed constant. local holds every
// name the enclosing top-level declaration declares itself; such a name
// may shadow the constant (or the package qualifier), so it is refused.
func (c *checker) allowedConst(e ast.Expr, qual string, local map[string]bool) bool {
	var id *ast.Ident
	switch v := e.(type) {
	case *ast.Ident:
		if qual != "" || local[v.Name] {
			return false
		}
		id = v
	case *ast.SelectorExpr:
		if qual == "" || !isIdent(v.X, qual) || local[qual] {
			return false
		}
		id = v.Sel
	default:
		return false
	}
	want, ok := c.allowed[id.Name]
	return ok && c.consts[id.Name] == want
}

// localNames is every name declared inside a top-level declaration, in
// any scope: parameters, results, receivers, :=, var, const, range and
// type-switch variables, labels and local types. Over-approximating scope
// is deliberate: a shadowing name anywhere in the function is refused.
func localNames(decl ast.Decl) map[string]bool {
	names := map[string]bool{}
	addFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				names[n.Name] = true
			}
		}
	}
	var body ast.Node = decl
	if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok != token.VAR {
		return names // package-level const and type declarations declare no locals
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			addFields(n.Recv)
		case *ast.FuncType:
			addFields(n.TypeParams)
			addFields(n.Params)
			addFields(n.Results)
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for _, l := range n.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						names[id.Name] = true
					}
				}
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				for _, x := range []ast.Expr{n.Key, n.Value} {
					if id, ok := x.(*ast.Ident); ok {
						names[id.Name] = true
					}
				}
			}
		case *ast.DeclStmt:
			if gd, ok := n.Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for _, id := range sp.Names {
							names[id.Name] = true
						}
					case *ast.TypeSpec:
						names[sp.Name.Name] = true
					}
				}
			}
		case *ast.LabeledStmt:
			names[n.Label.Name] = true
		}
		return true
	})
	return names
}

// directCalls is every selector that is the function of a call
// expression in decl, as written (no parentheses or conversions between).
func directCalls(decl ast.Decl) map[*ast.SelectorExpr]bool {
	called := map[*ast.SelectorExpr]bool{}
	ast.Inspect(decl, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if se, ok := call.Fun.(*ast.SelectorExpr); ok {
				called[se] = true
			}
		}
		return true
	})
	return called
}

func hasConcat(nodes []ast.Expr) bool {
	found := false
	for _, n := range nodes {
		ast.Inspect(n, func(x ast.Node) bool {
			if be, ok := x.(*ast.BinaryExpr); ok && be.Op == token.ADD {
				found = true
			}
			if ae, ok := x.(*ast.AssignStmt); ok && ae.Tok == token.ADD_ASSIGN {
				found = true
			}
			return !found
		})
	}
	return found
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func isSel(e ast.Expr, pkg string, names ...string) bool {
	se, ok := e.(*ast.SelectorExpr)
	if !ok || !isIdent(se.X, pkg) {
		return false
	}
	for _, n := range names {
		if se.Sel.Name == n {
			return true
		}
	}
	return false
}

func typeName(e ast.Expr) string {
	if st, ok := e.(*ast.StarExpr); ok {
		e = st.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
