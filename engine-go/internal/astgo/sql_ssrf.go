package astgo

import (
	"go/ast"
	"go/token"
	"strings"
)

func inspectSecurityCalls(fset *token.FileSet, file *ast.File, path string, emit func(ruleID, category, title string, line int, snippet string)) {
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		line := fset.Position(call.Pos()).Line
		if rule, cat, title, snip, hit := detectSQLInjectionCall(call); hit {
			emit(rule, cat, title, line, snip)
		}
		if rule, cat, title, snip, hit := detectSSRFCall(call); hit {
			emit(rule, cat, title, line, snip)
		}
		if rule, cat, title, snip, hit := detectExecCommand(call); hit {
			emit(rule, cat, title, line, snip)
		}
		return true
	})
}

func detectSQLInjectionCall(call *ast.CallExpr) (rule, cat, title, snippet string, ok bool) {
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if isSel {
		if id, ok2 := sel.X.(*ast.Ident); ok2 && id.Name == "fmt" && (sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Sprint") {
			if formatLooksLikeSQL(call.Args) {
				return "go.injection.sql-concat", "injection", "SQL built with fmt formatting", formatArgSnippet(call.Args), true
			}
		}
	}
	return "", "", "", "", false
}

func formatLooksLikeSQL(args []ast.Expr) bool {
	if len(args) == 0 {
		return false
	}
	lit, ok := args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	v := strings.ToLower(lit.Value)
	return strings.Contains(v, "select") || strings.Contains(v, "where") || strings.Contains(v, "insert")
}

func formatArgSnippet(args []ast.Expr) string {
	if len(args) == 0 {
		return ""
	}
	if lit, ok := args[0].(*ast.BasicLit); ok {
		return lit.Value
	}
	return "formatted SQL"
}

func detectSSRFCall(call *ast.CallExpr) (rule, cat, title, snippet string, ok bool) {
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if !isSel {
		return "", "", "", "", false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", "", "", "", false
	}
	if id.Name == "http" && (sel.Sel.Name == "Get" || sel.Sel.Name == "Post") {
		if len(call.Args) > 0 && !isConstString(call.Args[0]) {
			return "go.ssrf.http-client", "ssrf", "Outbound http call with non-constant URL", "http." + sel.Sel.Name, true
		}
	}
	return "", "", "", "", false
}

func detectExecCommand(call *ast.CallExpr) (rule, cat, title, snippet string, ok bool) {
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if isSel {
		if id, ok2 := sel.X.(*ast.Ident); ok2 && id.Name == "exec" && sel.Sel.Name == "Command" {
			return "go.command_exec", "command_exec", "exec.Command in changed Go code", "exec.Command", true
		}
	}
	return "", "", "", "", false
}

func isConstString(expr ast.Expr) bool {
	_, ok := expr.(*ast.BasicLit)
	return ok
}
