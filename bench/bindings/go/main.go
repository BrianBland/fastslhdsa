// Command harness times the Go binding as the bench/bindings harness contract
// says and prints one JSON line per (parameter set, scenario) on stdout.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	fastslhdsa "github.com/gakonst/fastslhdsa/bindings/go"
)

const (
	language         = "Go"
	scenariosDefault = "keygen,sign,signer_1,signer_4,verify"
	setsDefault      = "SLH-DSA-SHA2-128s"
	runsDefault      = 15
	verifyRunsFactor = 10
	warmupCalls      = 3
	messageBytes     = 32
	cacheLayers      = 2
	threadsMax       = 16
	// millisecondsPerSecond converts performance counter ticks on Windows.
	millisecondsPerSecond = 1000
)

const signerPrefix = "signer_"

var digits = regexp.MustCompile("^[0-9]+$")

// record keeps the contract's key order through its field order.
type record struct {
	Language      string  `json:"language"`
	Platform      string  `json:"platform"`
	CPU           string  `json:"cpu"`
	Cores         int     `json:"cores"`
	LibraryCommit string  `json:"library_commit"`
	ParameterSet  string  `json:"parameter_set"`
	Scenario      string  `json:"scenario"`
	Runs          int     `json:"runs"`
	MedianMs      float64 `json:"median_ms"`
	MinMs         float64 `json:"min_ms"`
}

func fail(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, "go harness: "+format+"\n", arguments...)
	os.Exit(1)
}

func check(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

func environment(name, fallback string) string {
	if value, found := os.LookupEnv(name); found {
		return value
	}
	return fallback
}

func environmentList(name, fallback string) []string {
	var values []string
	for _, value := range strings.Split(environment(name, fallback), ",") {
		if value != "" {
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		fail("%s is empty", name)
	}
	return values
}

func positiveInteger(name, fallback string) int {
	text := environment(name, fallback)
	value, err := strconv.Atoi(text)
	if !digits.MatchString(text) || err != nil || value <= 0 {
		fail("%s must be a positive integer, got %q", name, text)
	}
	return value
}

// signerThreads is the thread count of signer_<T> or signer_all.
func signerThreads(scenario string) int {
	count := strings.TrimPrefix(scenario, signerPrefix)
	threads := 0
	switch {
	case count == "all":
		threads = positiveInteger("FASTSLHDSA_BENCH_THREADS_ALL", "")
	case digits.MatchString(count):
		threads, _ = strconv.Atoi(count)
	default:
		fail("unknown scenario %q", scenario)
	}
	if threads == 0 || threads > threadsMax {
		fail("%s needs 1..%d threads, got %d", scenario, threadsMax, threads)
	}
	return threads
}

// measure returns the sorted run times in milliseconds and the last signature.
func measure(runs int, operation func() fastslhdsa.Signature) ([]float64, fastslhdsa.Signature) {
	if runs <= 0 {
		panic("runs must be positive")
	}
	for call := 0; call < warmupCalls; call++ {
		operation()
	}
	times := make([]float64, runs)
	var result fastslhdsa.Signature
	for run := range times {
		started := clockTicks()
		result = operation()
		times[run] = ticksToMilliseconds(clockTicks() - started)
		if times[run] <= 0 {
			fail("run %d took %g ms: the clock did not advance", run, times[run])
		}
	}
	sort.Float64s(times)
	return times, result
}

func runSigning(publicKey *fastslhdsa.PublicKey, message []byte, scenario string, runs int, sign func() (fastslhdsa.Signature, error)) []float64 {
	times, signature := measure(runs, func() fastslhdsa.Signature {
		signature, err := sign()
		check(err, scenario)
		return signature
	})
	valid, err := fastslhdsa.Verify(publicKey, message, signature)
	check(err, scenario+" verify")
	if !valid {
		fail("%s: the last signature does not verify", scenario)
	}
	return times
}

func runSigner(secretKey *fastslhdsa.SecretKey, message []byte, scenario string, runs int) []float64 {
	signer, err := fastslhdsa.NewSigner(secretKey, fastslhdsa.WithThreads(signerThreads(scenario)), fastslhdsa.WithCacheLayers(cacheLayers))
	check(err, "NewSigner")
	defer func() { check(signer.Close(), "Signer.Close") }()
	return runSigning(secretKey.PublicKey(), message, scenario, runs, func() (fastslhdsa.Signature, error) {
		return signer.SignMessage(message)
	})
}

func runVerify(secretKey *fastslhdsa.SecretKey, message []byte, runs int) []float64 {
	signature, err := fastslhdsa.Sign(secretKey, message)
	check(err, "Sign")
	times, _ := measure(runs*verifyRunsFactor, func() fastslhdsa.Signature {
		valid, err := fastslhdsa.Verify(secretKey.PublicKey(), message, signature)
		check(err, "Verify")
		if !valid {
			fail("verify returned false")
		}
		return signature
	})
	return times
}

func runScenario(set fastslhdsa.ParameterSet, scenario string, message []byte, runs int) []float64 {
	publicKey, secretKey, err := fastslhdsa.GenerateKey(set)
	check(err, "GenerateKey")
	if strings.HasPrefix(scenario, signerPrefix) {
		return runSigner(secretKey, message, scenario, runs)
	}
	switch scenario {
	case "keygen":
		times, _ := measure(runs, func() fastslhdsa.Signature {
			_, _, err := fastslhdsa.GenerateKey(set)
			check(err, "GenerateKey")
			return fastslhdsa.Signature{}
		})
		return times
	case "sign":
		return runSigning(publicKey, message, scenario, runs, func() (fastslhdsa.Signature, error) {
			return fastslhdsa.Sign(secretKey, message)
		})
	case "verify":
		return runVerify(secretKey, message, runs)
	}
	fail("unknown scenario %q", scenario)
	return nil
}

func main() {
	scenarios := environmentList("FASTSLHDSA_BENCH_SCENARIOS", scenariosDefault)
	sets := environmentList("FASTSLHDSA_BENCH_SETS", setsDefault)
	if len(sets) == 1 && sets[0] == "all" {
		sets = nil
		for _, set := range fastslhdsa.ParameterSets() {
			sets = append(sets, set.String())
		}
	}
	runs := positiveInteger("FASTSLHDSA_BENCH_RUNS", strconv.Itoa(runsDefault))
	cores, err := strconv.Atoi(environment("FASTSLHDSA_BENCH_CORES", "0"))
	check(err, "FASTSLHDSA_BENCH_CORES")
	message := make([]byte, messageBytes)
	for index := range message {
		message[index] = byte(index)
	}
	encoder := json.NewEncoder(os.Stdout)
	for _, name := range sets {
		set, err := fastslhdsa.ParseParameterSet(name)
		check(err, "parameter set")
		for _, scenario := range scenarios {
			times := runScenario(set, scenario, message, runs)
			check(encoder.Encode(record{
				Language: language, Platform: environment("FASTSLHDSA_BENCH_PLATFORM", "unknown"),
				CPU: environment("FASTSLHDSA_BENCH_CPU", "unknown"), Cores: cores,
				LibraryCommit: environment("FASTSLHDSA_BENCH_COMMIT", "unknown"),
				ParameterSet:  name, Scenario: scenario, Runs: len(times),
				MedianMs: times[len(times)/2], MinMs: times[0],
			}), "write")
		}
	}
}
