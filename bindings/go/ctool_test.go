//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildCProgram compiles testdata/<name>.c against the static library this
// package links, with the C compiler cgo uses.
func buildCProgram(t testing.TB, name string, extraFlags ...string) string {
	t.Helper()
	if os.Getenv("FASTSLHDSA_SKIP_C_PROGRAMS") == "1" {
		t.Skip("FASTSLHDSA_SKIP_C_PROGRAMS=1")
	}
	ccOutput, err := exec.Command("go", "env", "CC").Output()
	if err != nil {
		t.Fatalf("go env CC: %v", err)
	}
	compiler := strings.Fields(strings.TrimSpace(string(ccOutput)))
	if len(compiler) == 0 {
		t.Fatal("go env CC is empty")
	}
	module, _ := os.Getwd()
	binary := filepath.Join(t.TempDir(), name)
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	args := append(compiler[1:], "-O2", "-I", module)
	if runtime.GOOS == "windows" {
		args = append(args, "-DFASTSLHDSA_STATIC")
	}
	args = append(args, extraFlags...)
	args = append(args, filepath.Join(module, "testdata", name+".c"),
		filepath.Join(module, "libfastslhdsa_"+nativeLibraryKey+".a"), "-o", binary)
	switch runtime.GOOS {
	case "linux":
		args = append(args, "-lpthread")
	case "windows":
		args = append(args, "-lbcrypt", "-lntdll")
	}
	command := exec.Command(compiler[0], args...)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(command.Args, " "), err, output)
	}
	return binary
}
