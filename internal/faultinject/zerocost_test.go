package faultinject_test

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const zeroCostPackage = "./testdata/zerocost"

// TestPointCompilesAway compares Hot's generated code with a function that
// just returns nil. The tagged build must still call Point, so the test also
// verifies that the fixture exercises the real injection point.
func TestPointCompilesAway(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		asm := compileZeroCost(t, "")
		hot, baseline := functionCode(t, asm, "Hot"), functionCode(t, asm, "Baseline")
		if !slices.Equal(hot.code, baseline.code) || !slices.Equal(hot.relocs, baseline.relocs) {
			t.Fatalf("Hot differs from Baseline:\nHot: %+v\nBaseline: %+v\n%s", hot, baseline, asm)
		}
	})
	t.Run("tagged", func(t *testing.T) {
		asm := compileZeroCost(t, "holepunch_faultinject")
		hot := functionCode(t, asm, "Hot")
		for _, reloc := range hot.relocs {
			// Go prints the symbol followed by an architecture-specific addend.
			symbol, _, _ := strings.Cut(reloc.target, "+")
			if symbol != "github.com/djylb/holepunch/internal/faultinject.Point" {
				continue
			}
			// These are the Go toolchain's direct call relocations.
			switch reloc.kind {
			case "R_CALL", "R_CALLARM", "R_CALLARM64", "R_CALLLOONG64", "R_CALLMIPS",
				"R_CALLPOWER", "R_RISCV_CALL", "R_RISCV_JAL", "R_RISCV_JAL_TRAMP":
				return
			}
		}
		t.Fatalf("Hot has no call to faultinject.Point:\n%s", asm)
	})
}

func compileZeroCost(t *testing.T, tags string) []byte {
	t.Helper()
	// Use go list to resolve the tagged imports, then invoke the compiler
	// directly. go build caches archives and compiler output separately and
	// can succeed on a cache hit even if the cached assembly is missing.
	list := exec.CommandContext(t.Context(), "go", "list", "-deps", "-export", "-race=false",
		"-tags="+tags, "-f", "{{if .Export}}packagefile {{.ImportPath}}={{.Export}}{{end}}", zeroCostPackage)
	var stderr bytes.Buffer
	list.Stderr = &stderr
	imports, err := list.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s\n%s", err, imports, &stderr)
	}

	dir := t.TempDir()
	importcfg := filepath.Join(dir, "importcfg")
	if err := os.WriteFile(importcfg, imports, 0o600); err != nil {
		t.Fatal(err)
	}
	compile := exec.CommandContext(t.Context(), "go", "tool", "compile", "-S", "-p", "zerocost",
		"-importcfg", importcfg, "-o", filepath.Join(dir, "zerocost.o"), zeroCostPackage+"/zerocost.go")
	asm, err := compile.CombinedOutput()
	if err != nil {
		t.Fatalf("go tool compile: %v\n%s", err, asm)
	}
	return asm
}

// The hex dump follows the instruction listing and is separated from its
// printable rendering by at least two spaces.
var hexDump = regexp.MustCompile(`^\s+0x[0-9a-f]+ ((?:[0-9a-f]{2} )*[0-9a-f]{2}) {2}`)

var relocationLine = regexp.MustCompile(`^\s+rel (\S+) t=(\S+) (.+)$`)

type relocation struct {
	location string
	kind     string
	target   string
}

type compiledCode struct {
	code   []string
	relocs []relocation
}

func functionCode(t *testing.T, asm []byte, name string) compiledCode {
	t.Helper()
	var fn compiledCode
	inFunction := false
	scanner := bufio.NewScanner(bytes.NewReader(asm))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		if line[0] != '\t' && line[0] != ' ' {
			if inFunction {
				break
			}
			fields := strings.Fields(line)
			inFunction = len(fields) >= 2 && fields[0] == "zerocost."+name && fields[1] == "STEXT"
			continue
		}
		if !inFunction {
			continue
		}
		if match := hexDump.FindStringSubmatch(line); match != nil {
			fn.code = append(fn.code, match[1])
		}
		// R_USEIFACEMETHOD is linker reachability metadata. It survives
		// dead-code elimination but does not change the machine code.
		if strings.HasPrefix(strings.TrimSpace(line), "rel ") {
			match := relocationLine.FindStringSubmatch(line)
			if match == nil {
				t.Fatalf("unexpected relocation in zerocost.%s: %s", name, line)
			}
			if match[2] != "R_USEIFACEMETHOD" {
				fn.relocs = append(fn.relocs, relocation{location: match[1], kind: match[2], target: match[3]})
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(fn.code) == 0 {
		t.Fatalf("no machine code for zerocost.%s:\n%s", name, asm)
	}
	return fn
}
