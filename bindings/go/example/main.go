// Command example signs and verifies with fastslhdsa: one-shot, with a
// Signer, and with a context string.
//
//	go run github.com/gakonst/fastslhdsa/bindings/go/example
package main

import (
	"fmt"
	"log"

	fastslhdsa "github.com/gakonst/fastslhdsa/bindings/go"
)

func main() {
	publicKey, secretKey, err := fastslhdsa.GenerateKey(fastslhdsa.SHA2_128s)
	if err != nil {
		log.Fatal(err)
	}
	defer secretKey.Zeroize()
	message := []byte("hello, post-quantum world")

	signature, err := fastslhdsa.Sign(secretKey, message)
	if err != nil {
		log.Fatal(err)
	}
	valid, err := fastslhdsa.Verify(publicKey, message, signature)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d-byte signature, valid=%v\n", publicKey.ParameterSet(), signature.Len(), valid)

	signer, err := fastslhdsa.NewSigner(secretKey)
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Close()
	context := fastslhdsa.WithContext([]byte("example/v1"))
	for i := 0; i < 3; i++ {
		signature, err := signer.SignMessage(message, context)
		if err != nil {
			log.Fatal(err)
		}
		valid, err := fastslhdsa.Verify(publicKey, message, signature, context)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("signer signature %d valid=%v\n", i, valid)
	}
	tampered := append([]byte{}, message...)
	tampered[0] ^= 1
	valid, _ = fastslhdsa.Verify(publicKey, tampered, signature)
	fmt.Printf("tampered message valid=%v\n", valid)
	fmt.Printf("secret key prints as %v\n", secretKey)
	fmt.Printf("library %s, CPU path %s\n", fastslhdsa.LibraryVersion(), fastslhdsa.CPUVariant())
}
