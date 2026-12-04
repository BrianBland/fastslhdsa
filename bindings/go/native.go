//go:build ignore

// native builds or packages the static native libraries this module links.
//
//	go run native.go build [-key linux_amd64]     zig build lib from the repository checkout
//	go run native.go package -dist DIR -out DIR   copy prebuilt libraries from zig build dist
//
// go generate runs "build" for the host. Neither command downloads anything.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// platform is one GOOS/GOARCH (and libc) this module ships a library for.
type platform struct {
	key        string // suffix of libfastslhdsa_<key>.a and link_<key>.go
	distTarget string // directory under zig-out/dist
	zigTarget  string // -Dtarget of zig build lib
}

// staticLibrary is the file name of the static library zig build installs
// for a target: fastslhdsa_static.lib on Windows (fastslhdsa.lib there is the
// DLL's import library), libfastslhdsa.a elsewhere.
func (p platform) staticLibrary() string {
	if strings.HasPrefix(p.key, "windows_") {
		return "fastslhdsa_static.lib"
	}
	return "libfastslhdsa.a"
}

var platforms = []platform{
	{"linux_amd64", "x86_64-linux-gnu", "x86_64-linux-gnu.2.17"},
	{"linux_amd64_musl", "x86_64-linux-musl", "x86_64-linux-musl"},
	{"linux_arm64", "aarch64-linux-gnu", "aarch64-linux-gnu.2.17"},
	{"linux_arm64_musl", "aarch64-linux-musl", "aarch64-linux-musl"},
	{"darwin_amd64", "x86_64-macos", "x86_64-macos"},
	{"darwin_arm64", "aarch64-macos", "aarch64-macos"},
	{"windows_amd64", "x86_64-windows-gnu", "x86_64-windows-gnu"},
	{"windows_arm64", "aarch64-windows-gnu", "aarch64-windows-gnu"},
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: go run native.go build|package [flags]")
	}
	var err error
	switch os.Args[1] {
	case "build":
		err = build(os.Args[2:])
	case "package":
		err = pack(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q (build or package)", os.Args[1])
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "fastslhdsa native: "+message)
	os.Exit(1)
}

func findPlatform(key string) (platform, error) {
	for _, p := range platforms {
		if p.key == key {
			return p, nil
		}
	}
	return platform{}, fmt.Errorf("unsupported platform %q (supported: %s)", key, platformKeys())
}

func platformKeys() string {
	keys := make([]string, 0, len(platforms))
	for _, p := range platforms {
		keys = append(keys, p.key)
	}
	return strings.Join(keys, ", ")
}

// hostKey is GOOS_GOARCH of the build (go generate exports them), with _musl
// on a musl-based Linux host.
func hostKey() string {
	goos, goarch := os.Getenv("GOOS"), os.Getenv("GOARCH")
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	key := goos + "_" + goarch
	if runtime.GOOS == "linux" && goos == runtime.GOOS && goarch == runtime.GOARCH && hostIsMusl() {
		key += "_musl"
	}
	return key
}

func hostIsMusl() bool {
	matches, _ := filepath.Glob("/lib/ld-musl-*.so.1")
	return len(matches) > 0
}

func moduleDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "native.go")); err != nil {
		return "", errors.New("run from the module directory bindings/go (go generate does)")
	}
	return dir, nil
}

func build(args []string) error {
	flags := flag.NewFlagSet("build", flag.ExitOnError)
	key := flags.String("key", hostKey(), "platform: "+platformKeys())
	optimize := flags.String("optimize", "ReleaseFast", "zig -Dlib-optimize")
	_ = flags.Parse(args)
	target, err := findPlatform(*key)
	if err != nil {
		return err
	}
	module, err := moduleDir()
	if err != nil {
		return err
	}
	repository := filepath.Clean(filepath.Join(module, "..", ".."))
	if _, err := os.Stat(filepath.Join(repository, "build.zig")); err != nil {
		return fmt.Errorf("no build.zig at %s: go generate needs a checkout of the whole repository", repository)
	}
	zig := os.Getenv("ZIG")
	if zig == "" {
		zig = "zig"
	}
	if _, err := exec.LookPath(zig); err != nil {
		return fmt.Errorf("zig not found (%v): install the Zig version in build.zig.zon (minimum_zig_version) and put it on PATH, or set ZIG", err)
	}
	prefix := filepath.Join(module, ".zig-out", target.key)
	command := exec.Command(zig, "build", "lib", "-Dlib-optimize="+*optimize, "--prefix", prefix)
	if target.key != hostKey() {
		command.Args = append(command.Args, "-Dtarget="+target.zigTarget)
	}
	// FASTSLHDSA_ZIG_JOBS limits zig's parallel jobs; FASTSLHDSA_ZIG_FLAGS adds any other flags.
	if jobs := os.Getenv("FASTSLHDSA_ZIG_JOBS"); jobs != "" {
		command.Args = append(command.Args, "-j"+jobs)
	}
	command.Args = append(command.Args, strings.Fields(os.Getenv("FASTSLHDSA_ZIG_FLAGS"))...)
	command.Dir, command.Stdout, command.Stderr = repository, os.Stdout, os.Stderr
	fmt.Fprintln(os.Stderr, "fastslhdsa native:", strings.Join(command.Args, " "))
	if err := command.Run(); err != nil {
		return fmt.Errorf("zig build failed: %v", err)
	}
	return install(module, target, filepath.Join(prefix, "lib"), filepath.Join(prefix, "include"), nil)
}

func pack(args []string) error {
	flags := flag.NewFlagSet("package", flag.ExitOnError)
	dist := flags.String("dist", "", "zig-out/dist of zig build dist (required)")
	out := flags.String("out", "", "output module directory (required; may be this directory)")
	allowMissing := flags.Bool("allow-missing", false, "skip platforms missing from -dist (local testing only)")
	_ = flags.Parse(args)
	if *dist == "" || *out == "" {
		return errors.New("package needs -dist and -out")
	}
	module, err := moduleDir()
	if err != nil {
		return err
	}
	sums, err := readSums(filepath.Join(*dist, "SHA256SUMS"))
	if err != nil && !*allowMissing {
		return err
	}
	if err := copyModule(module, *out); err != nil {
		return err
	}
	installed := 0
	for _, target := range platforms {
		lib := filepath.Join(*dist, target.distTarget, "lib")
		if _, err := os.Stat(lib); err != nil {
			if *allowMissing {
				fmt.Fprintln(os.Stderr, "fastslhdsa native: skipping missing", target.distTarget)
				continue
			}
			return fmt.Errorf("missing %s (zig build dist builds every target)", lib)
		}
		include := filepath.Join(*dist, target.distTarget, "include")
		if err := install(*out, target, lib, include, sums); err != nil {
			return err
		}
		installed++
	}
	if installed == 0 {
		return errors.New("no platform library found in -dist")
	}
	return nil
}

// install copies the static library of target and the header into module.
func install(module string, target platform, lib, include string, sums map[string]string) error {
	source := filepath.Join(lib, target.staticLibrary())
	if _, err := os.Stat(source); err != nil {
		return fmt.Errorf("no static library %s in %s", target.staticLibrary(), lib)
	}
	if sums != nil {
		name := target.distTarget + "/lib/" + filepath.Base(source)
		if err := verifySum(source, name, sums); err != nil {
			return err
		}
	}
	if err := copyFile(source, filepath.Join(module, "libfastslhdsa_"+target.key+".a")); err != nil {
		return err
	}
	header := filepath.Join(include, "fastslhdsa.h")
	if err := sameOrCopyHeader(header, filepath.Join(module, "fastslhdsa.h")); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "fastslhdsa native: installed", target.key)
	return nil
}

func sameOrCopyHeader(source, destination string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if existing, err := os.ReadFile(destination); err == nil && !bytes.Equal(existing, data) {
		fmt.Fprintln(os.Stderr, "fastslhdsa native: updating fastslhdsa.h from", source)
	}
	return os.WriteFile(destination, data, 0o644)
}

func readSums(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("SHA256SUMS of zig build dist: %v", err)
	}
	defer file.Close()
	sums := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		digest, name, ok := strings.Cut(scanner.Text(), "  ")
		if !ok {
			return nil, fmt.Errorf("bad SHA256SUMS line %q", scanner.Text())
		}
		sums[name] = digest
	}
	return sums, scanner.Err()
}

func verifySum(path, name string, sums map[string]string) error {
	want, ok := sums[name]
	if !ok {
		return fmt.Errorf("%s is not listed in SHA256SUMS", name)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if got := hex.EncodeToString(digest[:]); got != want {
		return fmt.Errorf("sha256 of %s is %s, SHA256SUMS says %s", name, got, want)
	}
	return nil
}

// copyModule copies the module's source files (not hidden directories or
// libraries) to out, unless out is the module itself.
func copyModule(module, out string) error {
	absoluteOut, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if absoluteOut == module {
		return nil
	}
	return filepath.WalkDir(module, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(module, path)
		hidden := strings.HasPrefix(entry.Name(), ".") && relative != "."
		if entry.IsDir() {
			if hidden || path == absoluteOut {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(absoluteOut, relative), 0o755)
		}
		if hidden || strings.HasSuffix(entry.Name(), ".a") {
			return nil
		}
		return copyFile(path, filepath.Join(absoluteOut, relative))
	})
}

func copyFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(destination)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
