package astgo

import (
	"go/ast"
	"go/token"
	"strings"
)

type authzGuard struct {
	line    int
	snippet string
	fprint  string
}

func collectAuthzGuards(fset *token.FileSet, file *ast.File) map[string][]authzGuard {
	out := make(map[string][]authzGuard)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || !isHTTPHandlerFunc(fn) {
			continue
		}
		name := fn.Name.Name
		guards := guardsInBlock(fset, fn.Body)
		if len(guards) > 0 {
			out[name] = guards
		}
	}
	return out
}

func isHTTPHandlerFunc(fn *ast.FuncDecl) bool {
	if fn.Body == nil {
		return false
	}
	if strings.HasPrefix(fn.Name.Name, "Test") {
		return false
	}
	for _, p := range fn.Type.Params.List {
		if hasHTTPResponseWriter(p.Type) {
			return true
		}
	}
	return false
}

func hasHTTPResponseWriter(t ast.Expr) bool {
	switch e := t.(type) {
	case *ast.StarExpr:
		return hasHTTPResponseWriter(e.X)
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && id.Name == "http" && e.Sel.Name == "ResponseWriter" {
			return true
		}
	}
	return false
}

func guardsInBlock(fset *token.FileSet, block *ast.BlockStmt) []authzGuard {
	if block == nil {
		return nil
	}
	var guards []authzGuard
	for _, st := range block.List {
		guards = append(guards, extractGuardFromStmt(fset, st)...)
	}
	return guards
}

func extractGuardFromStmt(fset *token.FileSet, st ast.Stmt) []authzGuard {
	ifs, ok := st.(*ast.IfStmt)
	if !ok {
		return nil
	}
	if !isActorResourceCompare(ifs.Cond) {
		return nil
	}
	if !bodyDeniesAccess(ifs.Body) {
		return nil
	}
	line := fset.Position(ifs.Pos()).Line
	snip := strings.TrimSpace(exprString(ifs.Cond))
	return []authzGuard{{
		line:    line,
		snippet: snip,
		fprint:  normalizeFprint(snip),
	}}
}

func normalizeFprint(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "\t", ""))
}

func isActorResourceCompare(expr ast.Expr) bool {
	be, ok := expr.(*ast.BinaryExpr)
	if !ok || be.Op != token.NEQ {
		return false
	}
	left, right := exprIdentNames(be.X, be.Y)
	if left == "" || right == "" {
		return false
	}
	return (isActorSide(left) && isResourceSide(right)) || (isActorSide(right) && isResourceSide(left))
}

func isActorSide(name string) bool {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "user") || strings.Contains(lower, "actor") || strings.Contains(lower, "principal") {
		return true
	}
	return strings.HasSuffix(lower, "uid") || lower == "uid"
}

func isResourceSide(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "owner") || strings.Contains(lower, "author") ||
		strings.Contains(lower, "seller") || strings.Contains(lower, "buyer")
}

func exprIdentNames(a, b ast.Expr) (string, string) {
	la, ok1 := a.(*ast.Ident)
	rb, ok2 := b.(*ast.Ident)
	if ok1 && ok2 {
		return la.Name, rb.Name
	}
	// Field selector e.g. listing.OwnerID
	return selectorName(a), selectorName(b)
}

func selectorName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	default:
		return ""
	}
}

func bodyDeniesAccess(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	for _, st := range body.List {
		if deniesAccessStmt(st) {
			return true
		}
	}
	return false
}

func deniesAccessStmt(st ast.Stmt) bool {
	switch s := st.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.ExprStmt:
		call, ok := s.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		return isHTTPErrorOrForbidden(call)
	case *ast.BlockStmt:
		for _, inner := range s.List {
			if deniesAccessStmt(inner) {
				return true
			}
		}
	}
	return false
}

func isHTTPErrorOrForbidden(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" && sel.Sel.Name == "Error" {
		return true
	}
	if sel.Sel.Name == "WriteHeader" && len(call.Args) > 0 {
		return isForbiddenStatus(call.Args[0])
	}
	return false
}

func isForbiddenStatus(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" {
		return sel.Sel.Name == "StatusForbidden" || sel.Sel.Name == "StatusUnauthorized"
	}
	return false
}

func exprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		return exprString(e.X) + " != " + exprString(e.Y)
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	default:
		return "cond"
	}
}

func usesMiddlewareAuthz(src string) bool {
	lower := strings.ToLower(src)
	needles := []string{
		"middleware", "requireauth", "authorize", "authz.", "authenticator",
		"withauth", ".use(", "requireowner", "checkownership",
	}
	for _, n := range needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}
