//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// misuse lines each must fail to compile.
var misuse = []string{
	"_, _ = fastslhdsa.Sign(pk, msg)",                          // public key where a secret key is expected
	"_, _ = fastslhdsa.Verify(sk, msg, sig)",                   // secret key where a public key is expected
	"_, _, _ = fastslhdsa.GenerateKey(1)",                      // raw integer as a parameter set
	"_, _ = fastslhdsa.SignPreHash(sk, 1, msg)",                // raw integer as a pre-hash
	"_, _ = fastslhdsa.Verify(pk, msg, msg)",                   // raw bytes as a signature
	"_, _ = fastslhdsa.Verify(pk, sig, msg)",                   // swapped message and signature
	"_, _ = fastslhdsa.NewSecretKey(fastslhdsa.SHA2_128s, pk)", // a key object where bytes are expected
}

// TestMisuseDoesNotCompile type-checks a program of misuse lines against
// this package and expects one compile error per line.
func TestMisuseDoesNotCompile(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	module, _ := os.Getwd()
	dir := t.TempDir()
	goMod := "module misuse\n\ngo 1.22\n\nrequire github.com/gakonst/fastslhdsa/bindings/go v0.0.0\n\n" +
		"replace github.com/gakonst/fastslhdsa/bindings/go => " + filepath.ToSlash(module) + "\n"
	program := "package main\n\nimport fastslhdsa \"github.com/gakonst/fastslhdsa/bindings/go\"\n\nfunc main() {\n" +
		"\tpk, sk, _ := fastslhdsa.GenerateKey(fastslhdsa.SHA2_128s)\n\tmsg := []byte(\"m\")\n" +
		"\tsig, _ := fastslhdsa.Sign(sk, msg)\n\t_, _, _ = pk, sk, sig\n"
	firstLine := strings.Count(program, "\n") + 1
	for _, line := range misuse {
		program += "\t" + line + "\n"
	}
	program += "}\n"
	for name, content := range map[string]string{"go.mod": goMod, "main.go": program} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("go", "build", "-gcflags=-e", "-o", os.DevNull, ".")
	command.Dir = dir
	command.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatal("misuse program compiled")
	}
	for index := range misuse {
		marker := "main.go:" + strconv.Itoa(firstLine+index) + ":"
		if !strings.Contains(string(output), marker) {
			t.Errorf("line %q compiled (no error at %s)\n%s", misuse[index], marker, output)
		}
	}
}
