// Type-level checks of the declarations: npx tsc -p test/tsconfig.json
import { ParameterSet, PreHash, PublicKey, SecretKey, Signature, Signer, keygen, sign, verify, signPrehash, ArgumentError } from 'fastslhdsa';

const { publicKey, secretKey } = keygen(ParameterSet.SHAKE_128F);
const message = new Uint8Array(4);
const signature: Signature = sign(secretKey, message, { context: new Uint8Array(1) });
const valid: boolean = verify(publicKey, message, signature);
const fromWire: boolean = verify(publicKey, message, signature.toBytes());
signPrehash(secretKey, message, PreHash.SHA2_256);
const signer = new Signer(secretKey, { threads: 4, cacheLayers: 2 });
const later: Promise<Signature> = signer.signAsync(message);
const key: PublicKey = signer.publicKey;
void [valid, fromWire, later, key, ArgumentError];

// @ts-expect-error a secret key is not a public key
verify(secretKey, message, signature);
// @ts-expect-error a public key cannot sign
sign(publicKey, message);
// @ts-expect-error raw bytes are not a key
sign(secretKey.exportBytes(), message);
// @ts-expect-error parameter sets are not integers
keygen(1);
// @ts-expect-error pre-hash functions are not strings
signPrehash(secretKey, message, 'SHA2-256');
// @ts-expect-error messages are bytes, not strings
sign(secretKey, 'hello');
// @ts-expect-error the option is context
sign(secretKey, message, { ctx: new Uint8Array(1) });
// @ts-expect-error cacheLayers is 0, 1 or 2
new Signer(secretKey, { cacheLayers: 3 });
// @ts-expect-error constructors are private
new PublicKey();
// @ts-expect-error a public key is not a secret key
const wrong: SecretKey = publicKey;
void wrong;
