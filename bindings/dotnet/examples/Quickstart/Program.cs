using System;
using System.Text;
using FastSlhDsa;

// Keys, a hedged signature and its verification (SLH-DSA-SHA2-128s by default).
using SecretKey key = Fips205.GenerateKey();
byte[] message = Encoding.UTF8.GetBytes("hello, post-quantum world");
Signature signature = Fips205.Sign(key, message, context: "example/v1"u8);
bool valid = Fips205.Verify(key.PublicKey, message, signature, context: "example/v1"u8);
Console.WriteLine($"{key.ParameterSet.Name()}: {signature.Length}-byte signature, valid = {valid}");
Console.WriteLine($"key: {key}");

// Many signatures with one key: a Signer keeps threads and a verified cache.
using (var signer = new Signer(key))
{
    for (int i = 0; i < 3; i++)
    {
        byte[] numbered = Encoding.UTF8.GetBytes($"message {i}");
        Signature fast = signer.Sign(numbered);
        Console.WriteLine($"signer message {i}: valid = {Fips205.Verify(signer.PublicKey, numbered, fast)}");
    }
}

// A tampered message does not verify; it returns false rather than throwing.
message[0] ^= 1;
Console.WriteLine($"tampered: valid = {Fips205.Verify(key.PublicKey, message, signature, context: "example/v1"u8)}");
Console.WriteLine($"native library {SlhDsaLibrary.Version} ({SlhDsaLibrary.RuntimeIdentifier}, {SlhDsaLibrary.CpuVariant})");
return valid ? 0 : 1;
