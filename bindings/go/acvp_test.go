//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(text)
	*h = decoded
	return err
}

type acvpCase struct {
	ID         int      `json:"tcId"`
	SKSeed     hexBytes `json:"skSeed"`
	SKPrf      hexBytes `json:"skPrf"`
	PKSeed     hexBytes `json:"pkSeed"`
	SK         hexBytes `json:"sk"`
	PK         hexBytes `json:"pk"`
	Message    hexBytes `json:"message"`
	Context    hexBytes `json:"context"`
	HashAlg    string   `json:"hashAlg"`
	Signature  hexBytes `json:"signature"`
	TestPassed *bool    `json:"testPassed"`
}

type acvpGroup struct {
	ID            int        `json:"tgId"`
	ParameterSet  string     `json:"parameterSet"`
	Deterministic bool       `json:"deterministic"`
	Interface     string     `json:"signatureInterface"`
	PreHash       string     `json:"preHash"`
	Tests         []acvpCase `json:"tests"`
}

func loadGroups(t *testing.T, mode string, set ParameterSet) []acvpGroup {
	t.Helper()
	path := filepath.Join(vectorDir(t, "ACVP"), mode, set.String()+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []acvpGroup `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if len(file.Groups) == 0 {
		t.Fatalf("%s: no test groups", path)
	}
	return file.Groups
}

// acvpSets is SHA2-128s, or all twelve with FASTSLHDSA_ACVP_FULL=1.
func acvpSets() []ParameterSet {
	if os.Getenv("FASTSLHDSA_ACVP_FULL") == "1" {
		return ParameterSets()
	}
	return []ParameterSet{SHA2_128s}
}

func TestACVPKeyGen(t *testing.T) {
	for _, set := range ParameterSets() {
		count := 0
		for _, group := range loadGroups(t, "keyGen", set) {
			for _, test := range group.Tests {
				seed := append(append(append([]byte{}, test.SKSeed...), test.SKPrf...), test.PKSeed...)
				pk, sk, err := GenerateKeyFromSeed(set, seed)
				if err != nil {
					t.Fatalf("%s tc %d: %v", set, test.ID, err)
				}
				exported, _ := sk.Bytes()
				if !pk.Equal(mustPublicKey(t, set, test.PK)) || hex.EncodeToString(exported) != hex.EncodeToString(test.SK) {
					t.Fatalf("%s tc %d: key pair differs from the vector", set, test.ID)
				}
				count++
			}
		}
		t.Logf("%s: %d keyGen cases", set, count)
	}
}

func mustPublicKey(t *testing.T, set ParameterSet, b []byte) *PublicKey {
	t.Helper()
	pk, err := NewPublicKey(set, b)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return pk
}

// externalGroup reports whether the binding can run the group: the external
// (pure or pre-hash) interface. The internal interface is not exposed.
func externalGroup(group acvpGroup) bool {
	return group.Interface == "external"
}

func TestACVPSigGenDeterministic(t *testing.T) {
	for _, set := range acvpSets() {
		count := 0
		for _, group := range loadGroups(t, "sigGen", set) {
			if !externalGroup(group) || !group.Deterministic {
				continue
			}
			for _, test := range group.Tests {
				sk, err := NewSecretKey(set, test.SK)
				if err != nil {
					t.Fatalf("%s tc %d: %v", set, test.ID, err)
				}
				signature := signVector(t, sk, group, test)
				if hex.EncodeToString(signature.Bytes()) != hex.EncodeToString(test.Signature) {
					t.Fatalf("%s tc %d: signature differs from the vector", set, test.ID)
				}
				count++
			}
		}
		if count == 0 {
			t.Fatalf("%s: no deterministic external sigGen cases", set)
		}
		t.Logf("%s: %d deterministic sigGen cases", set, count)
	}
}

func signVector(t *testing.T, sk *SecretKey, group acvpGroup, test acvpCase) Signature {
	t.Helper()
	context := WithContext(test.Context)
	var signature Signature
	var err error
	if group.PreHash == "preHash" {
		preHash, parseErr := ParsePreHash(test.HashAlg)
		if parseErr != nil {
			t.Fatalf("tc %d: unknown hashAlg %q", test.ID, test.HashAlg)
		}
		signature, err = SignPreHashDeterministic(sk, preHash, test.Message, context)
	} else {
		signature, err = SignDeterministic(sk, test.Message, context)
	}
	if err != nil {
		t.Fatalf("tc %d: %v", test.ID, err)
	}
	return signature
}

func TestACVPSigGenSigner(t *testing.T) {
	set := SHA2_128s
	count := 0
	for _, group := range loadGroups(t, "sigGen", set) {
		if !externalGroup(group) || !group.Deterministic || group.PreHash != "pure" {
			continue
		}
		for _, test := range group.Tests[:2] {
			sk, err := NewSecretKey(set, test.SK)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := NewSigner(sk, WithThreads(2))
			if err != nil {
				t.Fatal(err)
			}
			signature, err := signer.SignDeterministic(test.Message, WithContext(test.Context))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(signature.Bytes()) != hex.EncodeToString(test.Signature) {
				t.Fatalf("tc %d: Signer signature differs from the vector", test.ID)
			}
			if err := signer.Close(); err != nil {
				t.Fatal(err)
			}
			count++
		}
	}
	if count == 0 {
		t.Fatal("no cases")
	}
}

func TestACVPSigVer(t *testing.T) {
	for _, set := range acvpSets() {
		count := 0
		for _, group := range loadGroups(t, "sigVer", set) {
			if !externalGroup(group) {
				continue
			}
			for _, test := range group.Tests {
				if test.TestPassed == nil {
					t.Fatalf("tc %d: no testPassed", test.ID)
				}
				pk := mustPublicKey(t, set, test.PK)
				var ok bool
				var err error
				if group.PreHash == "preHash" {
					preHash, parseErr := ParsePreHash(test.HashAlg)
					if parseErr != nil {
						t.Fatalf("tc %d: unknown hashAlg %q", test.ID, test.HashAlg)
					}
					ok, err = VerifyPreHash(pk, preHash, test.Message, NewSignature(test.Signature), WithContext(test.Context))
				} else {
					ok, err = Verify(pk, test.Message, NewSignature(test.Signature), WithContext(test.Context))
				}
				if err != nil {
					t.Fatalf("%s tc %d: %v", set, test.ID, err)
				}
				if ok != *test.TestPassed {
					t.Fatalf("%s tc %d: Verify = %v, want %v", set, test.ID, ok, *test.TestPassed)
				}
				count++
			}
		}
		if count == 0 {
			t.Fatalf("%s: no external sigVer cases", set)
		}
		t.Logf("%s: %d sigVer cases", set, count)
	}
}
