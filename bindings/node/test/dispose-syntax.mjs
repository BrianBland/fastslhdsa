// Loaded only by dispose.test.mjs on runtimes with using declarations.
import * as api from 'fastslhdsa';

export async function check(assert) {
  const message = new Uint8Array([1, 2, 3]);
  let escapedKey;
  let escapedSigner;
  {
    using secretKey = api.keygen().secretKey;
    using signer = new api.Signer(secretKey, { threads: 1, cacheLayers: 0 });
    assert.equal(api.verify(signer.publicKey, message, signer.sign(message)), true);
    escapedKey = secretKey;
    escapedSigner = signer;
  }
  assert.equal(escapedKey.closed, true);
  assert.equal(escapedSigner.closed, true);
  {
    await using signer = await api.Signer.create(api.keygen().secretKey, { cacheLayers: 0 });
    void signer.signAsync(message);
    escapedSigner = signer;
  }
  assert.equal(escapedSigner.closed, true);
}
