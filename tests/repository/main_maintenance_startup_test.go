package repository

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestMaintenanceStartupPrecedesSiteWriters(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "cmd/ols-wpanel/main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	positions := map[string]token.Pos{}
	var start token.Pos
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		positions[sel.Sel.Name] = call.Pos()
		if sel.Sel.Name == "Start" {
			if receiver, ok := sel.X.(*ast.CallExpr); ok {
				if factory, ok := receiver.Fun.(*ast.SelectorExpr); ok && factory.Sel.Name == "DefaultMaintenanceManager" {
					start = call.Pos()
				}
			}
		}
		return true
	})
	if start == token.NoPos || positions["RunUpgrades"] >= start {
		t.Fatal("recovery must follow schema upgrades")
	}
	for _, name := range []string{"ReconcilePending", "ResetStuckImageOptimizationJobs", "NewWPInventoryWorker", "NewWPInventoryScheduler", "StartRemoteBackupMaintenanceScheduler"} {
		if positions[name] == token.NoPos || positions[name] <= start {
			t.Errorf("%s must follow synchronous maintenance recovery", name)
		}
	}
	if positions["AutoDeployPluginUpdates"] != token.NoPos {
		t.Fatal("retired Optimizer must not be automatically deployed on startup")
	}
	// Every scheduled or administrative invocation returns before schema
	// migrations, daemon recovery, and the creation of the task queue.
	for _, flag := range []string{"resetAdmin", "refreshWhitelist", "unbanAll", "fileBackup", "runAutoBackup", "runScheduledCron"} {
		found := false
		ast.Inspect(file, func(node ast.Node) bool {
			branch, ok := node.(*ast.IfStmt)
			if !ok || branch.End() >= positions["RunMigrations"] {
				return true
			}
			if len(branch.Body.List) == 0 {
				return true
			}
			if _, ok := branch.Body.List[len(branch.Body.List)-1].(*ast.ReturnStmt); !ok {
				return true
			}
			ast.Inspect(branch.Cond, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == flag {
					found = true
				}
				return true
			})
			return true
		})
		if !found {
			t.Errorf("--%s must return before daemon initialization", flag)
		}
	}
	var barrier token.Pos
	ast.Inspect(file, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "waitForPanelAcceptance" {
				barrier = call.Pos()
			}
		}
		return true
	})
	if barrier == token.NoPos || barrier >= start || positions["SetupRouterForStartup"] >= barrier {
		t.Fatal("pending candidates must prepare the health route and wait for acceptance before restoring locks or claiming any work")
	}
	for _, name := range []string{"PrepareUpgrades", "SetupRouterForStartup"} {
		if positions[name] == token.NoPos || positions[name] >= barrier {
			t.Errorf("%s must precede maintenance health checks", name)
		}
	}
}
