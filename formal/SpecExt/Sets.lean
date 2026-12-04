import SpecExt.PreHash

/-! Names of the parameter sets and pre-hash functions as the NIST ACVP
vectors and the conformance vectors spell them. -/

namespace Spec

def parameterSets : List (String × Params) := [
  ("SLH-DSA-SHA2-128s", sha2_128s), ("SLH-DSA-SHA2-128f", sha2_128f),
  ("SLH-DSA-SHA2-192s", sha2_192s), ("SLH-DSA-SHA2-192f", sha2_192f),
  ("SLH-DSA-SHA2-256s", sha2_256s), ("SLH-DSA-SHA2-256f", sha2_256f),
  ("SLH-DSA-SHAKE-128s", shake_128s), ("SLH-DSA-SHAKE-128f", shake_128f),
  ("SLH-DSA-SHAKE-192s", shake_192s), ("SLH-DSA-SHAKE-192f", shake_192f),
  ("SLH-DSA-SHAKE-256s", shake_256s), ("SLH-DSA-SHAKE-256f", shake_256f)]

def PreHash.acvpName : PreHash → String
  | .sha2_224 => "SHA2-224" | .sha2_256 => "SHA2-256" | .sha2_384 => "SHA2-384"
  | .sha2_512 => "SHA2-512" | .sha2_512_224 => "SHA2-512/224" | .sha2_512_256 => "SHA2-512/256"
  | .sha3_224 => "SHA3-224" | .sha3_256 => "SHA3-256" | .sha3_384 => "SHA3-384"
  | .sha3_512 => "SHA3-512" | .shake128 => "SHAKE-128" | .shake256 => "SHAKE-256"

def PreHash.ofAcvpName? (name : String) : Option PreHash :=
  PreHash.all.find? (·.acvpName == name)

end Spec
