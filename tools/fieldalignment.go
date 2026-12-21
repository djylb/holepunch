//go:build ignore

// Run the pinned analyzer without adding a tool dependency to the library.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
)

const analyzer = "golang.org/x/tools/go/analysis/passes/fieldalignment/cmd/fieldalignment@v0.52.0"

func main() {
	// Each module is checked from its own directory: the repository has no
	// workspace file, so one invocation cannot span both modules.
	for _, dir := range []string{".", "standalone"} {
		for _, tags := range []string{"", "holepunch_faultinject"} {
			if err := check(dir, tags); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	}
}

func check(dir, tags string) error {
	cmd := exec.Command("go", "run", analyzer, "-json", "-tags="+tags, "./...")
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	// In JSON mode findings are arrays, while analyzer failures are objects.
	// Decoding an error object as an array deliberately fails the check.
	var packages map[string]map[string][]struct {
		Posn    string `json:"posn"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(out, &packages); err != nil {
		return fmt.Errorf("fieldalignment: %w", err)
	}
	var findings []string
	for _, pkg := range packages {
		for _, d := range pkg["fieldalignment"] {
			if strings.Contains(d.Message, "leading bytes of pointer data") {
				continue
			}
			findings = append(findings, d.Posn+": "+d.Message)
		}
	}
	if len(findings) != 0 {
		slices.Sort(findings)
		return fmt.Errorf("fieldalignment (%s, -tags=%s)\n%s", dir, tags, strings.Join(findings, "\n"))
	}
	return nil
}
