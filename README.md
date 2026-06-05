# openfhe-shamir-ckks-python

**t-out-of-n Threshold Decryption for OpenFHE CKKS — Python workaround**

## The problem

OpenFHE implements threshold FHE (multiparty CKKS) natively in C++, including
fault-tolerant t-out-of-n decryption via `ShareKeys` and `RecoverSharedKey`
(see [`threshold_fhe_aborts.cpp`](https://github.com/openfheorg/openfhe-network-examples)).

These functions are **not exposed in the Python bindings** (`openfhe-python`).
The Python wrapper only supports n-out-of-n threshold decryption, where all
parties must be present for decryption to succeed. If any party is absent,
decryption fails.

This means that from Python you cannot:
- tolerate absent or unresponsive parties
- implement fault-tolerant federated protocols
- reconstruct a missing party's decryption contribution

## The workaround

The OpenFHE Python bindings **do** expose serialization APIs:

```python
from openfhe import SerializeToFile, DeserializePrivateKey, BINARY
```

A secret key can be serialized to raw bytes and deserialized back into a
valid `PrivateKey` object that the CKKS context accepts normally. This is
the hook we exploit.

The approach:

1. **Setup phase** — each party serializes its own secret key to bytes and
   distributes Shamir shares of those bytes to all other parties over a
   secure channel. No party ever sees another party's full key.

2. **Normal operation (all parties present)** — standard n-out-of-n
   threshold decryption via `MultipartyDecryptLead` / `MultipartyDecryptMain`
   / `MultipartyDecryptFusion`.

3. **Fault-tolerant operation (party absent)** — any t available parties
   contribute their shares of the absent party's key. The coordinator
   reconstructs the absent key via Lagrange interpolation over GF(257) and
   uses it to compute the missing partial decryption. The rest of the protocol
   proceeds normally.

The reconstructed key is cryptographically identical to the original — the
CKKS context cannot distinguish it from a key generated natively.

## Why GF(257)?

Secret key bytes are in [0, 255]. Shamir's scheme requires a prime field
strictly larger than the secret's alphabet. GF(257) is the smallest such
field (257 is prime, 257 > 255).

**Critical implementation note:** polynomial coefficients must be drawn
uniformly from the *full* field GF(257), i.e. from [0, 256]. Using
`% 256` instead of `% 257` excludes the value 256 from the distribution,
breaks uniformity, and violates the perfect secrecy guarantee of Shamir's
scheme. The correct line is:

```python
coeffs = [byte_val] + [int(x) % SHAMIR_PRIME
                       for x in np.random.randint(0, SHAMIR_PRIME, t-1)]
```

## Security properties

- **Perfect secrecy**: any subset of fewer than t shares reveals zero
  information about the secret key. This is a proven property of Shamir's
  Secret Sharing over a prime field.
- **Correctness**: Lagrange interpolation over GF(p) exactly reconstructs
  the polynomial's constant term from any t evaluation points.
- **Integrity**: the `assert val <= 255` check in reconstruction detects
  corrupted shares or wrong indices before deserialization.

## Limitations

- **This is a prototype**, not a production-grade implementation. Share
  distribution is assumed to happen over a secure channel — the module does
  not implement any transport or authentication layer.
- The serialization round-trip through a temporary file is a consequence of
  the Python binding limitation. In a production setting, in-memory
  serialization would be preferable.
- Performance is proportional to the size of the serialized secret key
  (typically tens of KB for CKKS at HEStd_128_classic). For large n and t,
  the byte-by-byte polynomial evaluation can be slow — vectorization is
  left as an exercise.
- The workaround has been tested with OpenFHE 1.x and the CKKS scheme in
  multiparty mode with `NOISE_FLOODING_DECRYPT`. It has not been tested with
  BFV/BGV (which have native `NOISE_FLOODING_MULTIPARTY` support and may
  not need this workaround).

## Usage

```python
from shamir_ckks import generate_shamir_shares, recover_absent_key

NUM_PARTIES = 4
THRESHOLD_T = 3

# After multiparty KeyGen — key_pairs[i] is party i's KeyPair
shamir_shares = generate_shamir_shares(key_pairs, NUM_PARTIES, THRESHOLD_T)

# Later, when party 1 is absent:
absent_id         = 1
available_parties = [0, 2, 3]

sk_recovered = recover_absent_key(
    absent_party_id   = absent_id,
    available_parties = available_parties,
    shamir_shares     = shamir_shares,
    threshold_t       = THRESHOLD_T
)

# Use sk_recovered for MultipartyDecryptMain as if party 1 were present
partial = cc.MultipartyDecryptMain([ciphertext], sk_recovered)
```

## Requirements

- `openfhe` Python bindings (`openfhe-python`)
- `numpy`

## References

- OpenFHE network examples — threshold FHE with aborts (C++):
  https://github.com/openfheorg/openfhe-network-examples
- OpenFHE Python bindings:
  https://github.com/openfheorg/openfhe-python
- OpenFHE README — CryptoContext parameters and restrictions:
  https://github.com/openfheorg/openfhe-development/blob/main/src/pke/examples/README.md
- OpenFHE community — using NOISE_FLOODING_DECRYPT for CKKS in multiparty:
  https://openfhe.discourse.group/t/using-noise-flooding-decrypt-for-ckks-in-a-multiparty-setting/2297
- Li, Micciancio — On the Security of Homomorphic Encryption on Approximate
  Numbers (EUROCRYPT 2021):
  https://doi.org/10.1007/978-3-030-77870-5_23
