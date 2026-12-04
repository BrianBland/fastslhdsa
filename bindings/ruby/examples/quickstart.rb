# frozen_string_literal: true

# Runnable example: ruby -Ilib examples/quickstart.rb (from bindings/ruby).
require "fastslhdsa"

public_key, secret_key = FastSLHDSA.keygen # SLH-DSA-SHA2-128s
signature = FastSLHDSA.sign(secret_key, "hello", context: "example")
puts "verify: #{FastSLHDSA.verify(public_key, "hello", signature, context: "example")}"
puts "tampered: #{FastSLHDSA.verify(public_key, "hellO", signature, context: "example")}"

# Many signatures with one key: a Signer (threads + cache), always closed.
FastSLHDSA::Signer.open(secret_key) do |signer|
  signatures = %w[a b c].map { |message| signer.sign(message) }
  puts "signer: #{signatures.size} signatures of #{signatures.first.bytesize} bytes"
end

# Keys as bytes and back; the secret key never prints.
stored = secret_key.to_bytes
restored = FastSLHDSA::SecretKey.new(stored, :sha2_128s)
puts restored.inspect
puts "deterministic: #{FastSLHDSA.sign_deterministic(restored, "x") == FastSLHDSA.sign_deterministic(secret_key, "x")}"
digest_signature = FastSLHDSA.sign_prehash(secret_key, "large document", :sha2_256)
puts "prehash: #{FastSLHDSA.verify_prehash(public_key, "large document", digest_signature, :sha2_256)}"
secret_key.zeroize!
restored.zeroize!
