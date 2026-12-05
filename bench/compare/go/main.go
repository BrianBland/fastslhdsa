// CIRCL sign/slhdsa: SignRandomized (hedged) with crypto/rand. Prints every
// sample in the JSON format of c/harness.c.
package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const messageBytes = 32
const runsMax = 100000

func runsFromEnv(name string) int {
	runs, err := strconv.Atoi(os.Getenv(name))
	if err != nil || runs <= 0 || runs > runsMax {
		panic(name + " is not set to a positive run count")
	}
	return runs
}

func timeRuns(runs int, operation func()) []float64 {
	samples := make([]float64, 0, runs)
	for run := 0; run < runs; run++ {
		start := time.Now()
		operation()
		samples = append(samples, float64(time.Since(start).Nanoseconds())/1e6)
	}
	return samples
}

func samplesJSON(samples []float64) string {
	parts := make([]string, len(samples))
	for index, sample := range samples {
		parts[index] = strconv.FormatFloat(sample, 'f', 6, 64)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func main() {
	runtime.LockOSThread()
	keygenRuns, signRuns, verifyRuns := runsFromEnv("KEYGEN_RUNS"), runsFromEnv("SIGN_RUNS"), runsFromEnv("VERIFY_RUNS")
	messageData := make([]byte, messageBytes)
	for index := range messageData {
		messageData[index] = byte(index*7 + 1)
	}
	message := slhdsa.NewMessage(messageData)
	var public slhdsa.PublicKey
	var private slhdsa.PrivateKey
	keygen := func() {
		var err error
		public, private, err = slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
		if err != nil {
			panic(err)
		}
	}
	keygen()
	keygenSamples := timeRuns(keygenRuns, keygen)
	var signature []byte
	sign := func() {
		var err error
		signature, err = slhdsa.SignRandomized(&private, rand.Reader, message, nil)
		if err != nil {
			panic(err)
		}
	}
	sign()
	signSamples := timeRuns(signRuns, sign)
	if len(signature) != 7856 {
		panic("signature length")
	}
	verifyOk := slhdsa.Verify(&public, message, signature, nil)
	verifySamples := timeRuns(verifyRuns, func() { verifyOk = slhdsa.Verify(&public, message, signature, nil) && verifyOk })
	tampered := append([]byte{}, signature...)
	tampered[100] ^= 1
	tamperRejected := !slhdsa.Verify(&public, message, tampered, nil)
	fmt.Printf("{\"keygen_ms\":%s,\"sign_ms\":%s,\"verify_ms\":%s,\"verify_ok\":%v,\"tamper_rejected\":%v}\n",
		samplesJSON(keygenSamples), samplesJSON(signSamples), samplesJSON(verifySamples), verifyOk, tamperRejected)
	if !verifyOk || !tamperRejected {
		os.Exit(1)
	}
}
