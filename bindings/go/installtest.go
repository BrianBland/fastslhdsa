//go:build ignore

// installtest installs this module the way users do, with go get from a git
// repository at a module tag, into a clean GOPATH, and runs its tests, the
// ACVP vectors and the example against the installed copy.
//
//	go run installtest.go -dist ../../zig-out/dist [-repo ../..] [-race]
//
// It clones -repo into a temporary directory, commits the libraries of -dist
// there under the tag bindings/go/v<Version> (as a release does), and
// redirects https://github.com/gakonst/fastslhdsa to that clone with git's
// url.insteadOf, so the go command resolves the module exactly as from
// GitHub with GOPROXY=direct. Nothing is downloaded.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	modulePath    = "github.com/gakonst/fastslhdsa/bindings/go"
	repositoryURL = "https://github.com/gakonst/fastslhdsa"
)

func main() {
	repo := flag.String("repo", filepath.Join("..", ".."), "repository checkout to install from")
	dist := flag.String("dist", "", "zig build dist output (zig-out/dist)")
	allowMissing := flag.Bool("allow-missing", false, "allow a dist with only some platforms (local testing)")
	race := flag.Bool("race", false, "run the tests with -race")
	short := flag.Bool("short", false, "run the tests with -short (skips the slow small-signature sets' round trips)")
	keep := flag.Bool("keep", false, "keep the temporary directory")
	flag.Parse()
	if *dist == "" {
		fail("-dist is required")
	}
	version, err := moduleVersion()
	check(err)
	work, err := os.MkdirTemp("", "fastslhdsa-go-install-")
	check(err)
	if !*keep {
		defer os.RemoveAll(work)
	}
	absoluteDist, err := filepath.Abs(*dist)
	check(err)
	absoluteRepo, err := filepath.Abs(*repo)
	check(err)
	clone := filepath.Join(work, "fastslhdsa")
	tag := "bindings/go/v" + version
	run("", nil, "git", "clone", "--quiet", absoluteRepo, clone)
	packageArgs := []string{"run", "native.go", "package", "-dist", absoluteDist, "-out", "."}
	if *allowMissing {
		packageArgs = append(packageArgs, "-allow-missing")
	}
	run(filepath.Join(clone, "bindings", "go"), nil, "go", packageArgs...)
	run(clone, nil, "git", "add", "-f", "bindings/go")
	run(clone, gitIdentity(), "git", "commit", "--quiet", "-m", "release: Go module "+version+" with native libraries")
	run(clone, nil, "git", "tag", tag)

	environment := cleanEnvironment(work, clone, absoluteRepo)
	consumer := filepath.Join(work, "consumer")
	check(os.MkdirAll(consumer, 0o755))
	check(os.WriteFile(filepath.Join(consumer, "go.mod"), []byte("module consumer\n\ngo 1.22\n"), 0o644))
	run(consumer, environment, "go", "get", modulePath+"@v"+version)
	testArgs := []string{"test", "-count=1", "-v"}
	if *race {
		testArgs = append(testArgs, "-race")
	}
	if *short {
		testArgs = append(testArgs, "-short")
	}
	run(consumer, environment, "go", append(testArgs, modulePath)...)
	run(consumer, environment, "go", "vet", modulePath)
	run(consumer, environment, "go", "run", modulePath+"/example")
	check(os.WriteFile(filepath.Join(consumer, "main.go"), []byte(consumerProgram), 0o644))
	run(consumer, environment, "go", "mod", "vendor")
	// Windows runs a program by path only with an executable extension, and go build -o
	// writes exactly the name it is given.
	vendored := filepath.Join(work, "vendored")
	if runtime.GOOS == "windows" {
		vendored += ".exe"
	}
	run(consumer, environment, "go", "build", "-mod=vendor", "-o", vendored, ".")
	run(consumer, environment, vendored)
	fmt.Println("installtest: ok,", modulePath+"@v"+version, "installed from", tag)
}

const consumerProgram = `package main

import (
	"fmt"

	fastslhdsa "github.com/gakonst/fastslhdsa/bindings/go"
)

func main() {
	publicKey, secretKey, err := fastslhdsa.GenerateKey(fastslhdsa.Default)
	if err != nil {
		panic(err)
	}
	signature, err := fastslhdsa.Sign(secretKey, []byte("vendored"))
	if err != nil {
		panic(err)
	}
	valid, err := fastslhdsa.Verify(publicKey, []byte("vendored"), signature)
	if err != nil || !valid {
		panic("vendored build does not verify")
	}
	fmt.Println("vendored build: ok")
}
`

func moduleVersion() (string, error) {
	data, err := os.ReadFile("version.go")
	if err != nil {
		return "", fmt.Errorf("run from bindings/go: %v", err)
	}
	match := regexp.MustCompile(`const Version = "([0-9]+\.[0-9]+\.[0-9]+)"`).FindSubmatch(data)
	if match == nil {
		return "", fmt.Errorf("no Version in version.go")
	}
	return string(match[1]), nil
}

func gitIdentity() []string {
	return append(os.Environ(), "GIT_AUTHOR_NAME=installtest", "GIT_AUTHOR_EMAIL=installtest@localhost",
		"GIT_COMMITTER_NAME=installtest", "GIT_COMMITTER_EMAIL=installtest@localhost")
}

// cleanEnvironment is a fresh GOPATH and module cache, no proxy or checksum
// database, and git redirecting the GitHub URL to the local clone.
func cleanEnvironment(work, clone, repo string) []string {
	gitConfig := filepath.Join(work, "gitconfig")
	slashed := filepath.ToSlash(clone)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed // file:///C:/... on Windows
	}
	cloneURL := "file://" + slashed
	config := "[url \"" + cloneURL + "\"]\n\tinsteadOf = " + repositoryURL + "\n" +
		"[protocol \"file\"]\n\tallow = always\n"
	check(os.WriteFile(gitConfig, []byte(config), 0o644))
	keep := []string{}
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if strings.HasPrefix(name, "GO") || strings.HasPrefix(name, "GIT_") || strings.HasPrefix(name, "FASTSLHDSA_") {
			continue
		}
		keep = append(keep, variable)
	}
	gopath := filepath.Join(work, "gopath")
	return append(keep,
		"GOPATH="+gopath, "GOMODCACHE="+filepath.Join(gopath, "pkg", "mod"), "GOCACHE="+filepath.Join(work, "gocache"),
		"GOPROXY=direct", "GOSUMDB=off", "GOPRIVATE=github.com/gakonst", "GOFLAGS=-mod=mod", "GOWORK=off",
		"GOTOOLCHAIN=local", "CGO_ENABLED=1", "GIT_CONFIG_GLOBAL="+gitConfig, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL=file:https", "FASTSLHDSA_ACVP_DIR="+filepath.Join(repo, "vectors", "acvp"),
		"FASTSLHDSA_FORMAL_DIR="+filepath.Join(repo, "vectors", "formal"), "FASTSLHDSA_REQUIRE_VECTORS=1")
}

func run(dir string, environment []string, name string, args ...string) {
	command := exec.Command(name, args...)
	command.Dir, command.Env, command.Stdout, command.Stderr = dir, environment, os.Stdout, os.Stderr
	fmt.Fprintln(os.Stderr, "installtest:", name, strings.Join(args, " "))
	if err := command.Run(); err != nil {
		fail(fmt.Sprintf("%s %s: %v", name, strings.Join(args, " "), err))
	}
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "installtest: "+message)
	os.Exit(1)
}
