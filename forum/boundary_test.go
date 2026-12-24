package forum_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var forbiddenAuthorityPackages = []string{
	"github.com/WillBeebe/comlink/admission",
	"github.com/WillBeebe/comlink/handset",
	"github.com/WillBeebe/comlink/delivery",
	"github.com/WillBeebe/comlink/exchange",
	"github.com/WillBeebe/comlink/internal/authority",
	"github.com/WillBeebe/comlink/internal/exchange",
	"github.com/WillBeebe/forum",
}

func validateForumFileImports(file *ast.File) []string {
	var violations []string
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			violations = append(violations, "invalid import literal: "+imp.Path.Value)
			continue
		}
		for _, banned := range forbiddenAuthorityPackages {
			if importPath == banned || strings.HasPrefix(importPath, banned+"/") {
				violations = append(violations, "forbidden authority/legacy import: "+importPath)
			}
		}
		firstSeg, _, _ := strings.Cut(importPath, "/")
		isStdlib := !strings.Contains(firstSeg, ".")
		isForumPkg := importPath == "github.com/WillBeebe/comlink/forum" ||
			strings.HasPrefix(importPath, "github.com/WillBeebe/comlink/forum/")
		if !isStdlib && !isForumPkg {
			violations = append(violations, "non-stdlib external import outside comlink/forum boundary: "+importPath)
		}
	}
	return violations
}

func TestForumZeroAuthorityASTBoundary(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		checked++
		parsed, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s imports: %v", path, err)
		}
		for _, v := range validateForumFileImports(parsed) {
			t.Errorf("%s: %s", path, v)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk comlink/forum: %v", err)
	}
	if checked < 10 {
		t.Fatalf("expected >=10 Go files under comlink/forum, checked %d", checked)
	}
}

func TestZeroAuthorityASTGuardRejectsForbiddenImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, banned := range []string{
		"github.com/WillBeebe/comlink/admission",
		"github.com/WillBeebe/comlink/handset",
		"github.com/WillBeebe/comlink/delivery",
		"github.com/WillBeebe/comlink/exchange",
		"github.com/WillBeebe/comlink/exchange/sub",
		"github.com/WillBeebe/comlink/adapter",
	} {
		src := "package forum\nimport _ \"" + banned + "\"\n"
		parsed, err := parser.ParseFile(fset, "synthetic.go", src, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse synthetic source for %s: %v", banned, err)
		}
		if got := validateForumFileImports(parsed); len(got) == 0 {
			t.Fatalf("AST boundary check allowed forbidden import %q", banned)
		}
	}
}
