//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func writeFiles(t *testing.T, contents map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range contents {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runCrosscheck(t *testing.T, tool, mode string, set ParameterSet, dir string, key string) int {
	t.Helper()
	command := exec.Command(tool, mode, strconv.Itoa(int(set.id)), filepath.Join(dir, key),
		filepath.Join(dir, "msg"), filepath.Join(dir, "ctx"), filepath.Join(dir, "sig"))
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	return 0
}

// TestCrossCheckWithC signs with the binding and verifies with the C API
// directly, and the other way around.
func TestCrossCheckWithC(t *testing.T) {
	tool := buildCProgram(t, "crosscheck")
	for _, set := range []ParameterSet{SHA2_128s, SHAKE_128f, SHA2_192f} {
		pk, sk := mustKey(t, set)
		context := []byte("cross")
		signature, err := Sign(sk, message, WithContext(context))
		if err != nil {
			t.Fatal(err)
		}
		dir := writeFiles(t, map[string][]byte{"pk": pk.Bytes(), "msg": message, "ctx": context, "sig": signature.Bytes()})
		if code := runCrosscheck(t, tool, "verify", set, dir, "pk"); code != 0 {
			t.Fatalf("%s: C rejects the binding's signature (exit %d)", set, code)
		}
		tampered := writeFiles(t, map[string][]byte{"pk": pk.Bytes(), "msg": flipped(message, 0), "ctx": context, "sig": signature.Bytes()})
		if code := runCrosscheck(t, tool, "verify", set, tampered, "pk"); code != 1 {
			t.Fatalf("%s: C accepts a tampered message (exit %d)", set, code)
		}
		raw, _ := sk.Bytes()
		signDir := writeFiles(t, map[string][]byte{"sk": raw, "msg": message, "ctx": context})
		if code := runCrosscheck(t, tool, "sign", set, signDir, "sk"); code != 0 {
			t.Fatalf("%s: C sign failed (exit %d)", set, code)
		}
		fromC, err := os.ReadFile(filepath.Join(signDir, "sig"))
		if err != nil {
			t.Fatal(err)
		}
		mustVerify(t, pk, message, NewSignature(fromC), true, WithContext(context))
		deterministic, _ := SignDeterministic(sk, message, WithContext(context))
		if !deterministic.Equal(NewSignature(fromC)) {
			t.Fatalf("%s: deterministic signatures of C and the binding differ", set)
		}
	}
}
