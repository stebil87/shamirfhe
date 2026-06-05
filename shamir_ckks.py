"""
shamir_ckks.py
==============
t-out-of-n Threshold Decryption for OpenFHE CKKS (Python wrapper)

Workaround for the missing ShareKeys/RecoverSharedKey API in the OpenFHE
Python bindings. The native C++ implementation is available in:
  openfhe-network-examples/src/threshold_fhe_aborts.cpp

This module implements the equivalent functionality by operating on
serialized secret key bytes, distributing them as Shamir shares over
GF(257), and reconstructing absent parties' keys via Lagrange interpolation.

Why GF(257)?
  Secret key bytes are in [0, 255]. We need a prime field strictly larger
  than 255 to ensure every byte value is a valid field element and
  coefficients are drawn uniformly from the full field. GF(257) is the
  smallest such prime field.

Security note:
  Shamir Secret Sharing over GF(p) achieves perfect secrecy: any subset of
  fewer than t shares reveals zero information about the secret. The
  coefficients of the sharing polynomial must be drawn uniformly from GF(p)
  — including the value p-1 = 256. Using % (p-1) instead of % p would
  exclude 256 from the coefficient distribution and break perfect secrecy.

References:
  - OpenFHE network examples (threshold FHE with aborts):
    https://github.com/openfheorg/openfhe-network-examples
  - OpenFHE Python bindings:
    https://github.com/openfheorg/openfhe-python
  - OpenFHE community discussion on CKKS multiparty + noise flooding:
    https://openfhe.discourse.group/t/using-noise-flooding-decrypt-for-ckks-in-a-multiparty-setting/2297
"""

import os
import tempfile
import numpy as np
from openfhe import SerializeToFile, DeserializePrivateKey, BINARY


# ---------------------------------------------------------------------------
# Field parameter
# ---------------------------------------------------------------------------

SHAMIR_PRIME = 257  # smallest prime > 255; secret bytes are in [0, 255]


# ---------------------------------------------------------------------------
# Core Shamir functions
# ---------------------------------------------------------------------------

def shamir_split(secret_bytes: bytes, n: int, t: int) -> list[list[int]]:
    """
    Split secret_bytes into n shares using Shamir's Secret Sharing over GF(257).

    Each byte is split independently using a random degree-(t-1) polynomial
    whose constant term is the byte value. Any t shares suffice to reconstruct;
    fewer than t shares reveal nothing.

    Parameters
    ----------
    secret_bytes : bytes
        The secret to split (e.g. serialized OpenFHE secret key).
    n : int
        Total number of shares to generate.
    t : int
        Reconstruction threshold (minimum shares needed).

    Returns
    -------
    list of n lists, each containing len(secret_bytes) integers in [0, 256].
    shares[i] is the share for party i+1 (1-indexed x-coordinate).
    """
    assert 1 <= t <= n, f"Invalid threshold: t={t}, n={n}"
    shares = [[] for _ in range(n)]
    for byte_val in secret_bytes:
        # Polynomial: f(x) = byte_val + c1*x + c2*x^2 + ... + c_{t-1}*x^{t-1}
        # Coefficients drawn uniformly from GF(257) — must include 256.
        coeffs = [byte_val] + [
            int(x) % SHAMIR_PRIME
            for x in np.random.randint(0, SHAMIR_PRIME, t - 1)
        ]
        for i in range(n):
            x = i + 1  # 1-indexed to avoid f(0) = secret
            y = sum(c * pow(x, j, SHAMIR_PRIME)
                    for j, c in enumerate(coeffs)) % SHAMIR_PRIME
            shares[i].append(y)
    return shares


def shamir_reconstruct(shares_subset: list[list[int]],
                       indices: list[int]) -> bytes:
    """
    Reconstruct the secret from t shares via Lagrange interpolation over GF(257).

    Parameters
    ----------
    shares_subset : list of t lists
        The share values (each a list of integers).
    indices : list of t ints
        The 0-indexed party indices corresponding to shares_subset.
        Internally converted to 1-indexed x-coordinates.

    Returns
    -------
    bytes
        The reconstructed secret.
    """
    n_bytes = len(shares_subset[0])
    secret  = []
    xs      = [idx + 1 for idx in indices]  # 1-indexed x-coordinates

    for b in range(n_bytes):
        ys  = [shares_subset[i][b] for i in range(len(shares_subset))]
        val = 0
        for i in range(len(xs)):
            num = ys[i]
            den = 1
            for j in range(len(xs)):
                if i != j:
                    num = (num * (SHAMIR_PRIME - xs[j])) % SHAMIR_PRIME
                    den = (den * (xs[i] - xs[j] + SHAMIR_PRIME)) % SHAMIR_PRIME
            # Fermat's little theorem: den^{-1} = den^{p-2} mod p
            val = (val + num * pow(den, SHAMIR_PRIME - 2, SHAMIR_PRIME)) % SHAMIR_PRIME
        assert val <= 255, (
            f"Reconstruction error at byte {b}: val={val} > 255. "
            "This indicates corrupted shares or wrong indices."
        )
        secret.append(val)
    return bytes(secret)


# ---------------------------------------------------------------------------
# OpenFHE serialization helpers
# ---------------------------------------------------------------------------

def serialize_secret_key(sk) -> bytes:
    """
    Serialize an OpenFHE secret key to bytes via a temporary file.

    The OpenFHE Python bindings do not expose in-memory serialization,
    so we round-trip through a temp file.
    """
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as f:
        fname = f.name
    try:
        SerializeToFile(fname, sk, BINARY)
        with open(fname, 'rb') as f:
            return f.read()
    finally:
        os.unlink(fname)


def deserialize_secret_key(sk_bytes: bytes):
    """
    Deserialize bytes back into an OpenFHE PrivateKey via a temporary file.
    """
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as f:
        fname = f.name
    try:
        with open(fname, 'wb') as f:
            f.write(sk_bytes)
        sk, ok = DeserializePrivateKey(fname, BINARY)
        assert ok, "DeserializePrivateKey failed — corrupted bytes or wrong context?"
        return sk
    finally:
        os.unlink(fname)


# ---------------------------------------------------------------------------
# High-level threshold key management
# ---------------------------------------------------------------------------

def generate_shamir_shares(key_pairs: list, n: int, t: int) -> dict:
    """
    Generate Shamir shares for all parties' secret keys.

    Parameters
    ----------
    key_pairs : list of OpenFHE KeyPair
        One key pair per party (0-indexed).
    n : int
        Total number of parties.
    t : int
        Reconstruction threshold.

    Returns
    -------
    dict : shamir_shares[party_id] = list of n share-lists
        shamir_shares[i][j] is party j's share of party i's secret key.
    """
    shamir_shares = {}
    for party_id in range(n):
        sk_bytes = serialize_secret_key(key_pairs[party_id].secretKey)
        shamir_shares[party_id] = shamir_split(sk_bytes, n, t)
    return shamir_shares


def recover_absent_key(absent_party_id: int,
                       available_parties: list[int],
                       shamir_shares: dict,
                       threshold_t: int):
    """
    Recover the secret key of an absent party from available parties' shares.

    Parameters
    ----------
    absent_party_id : int
        0-indexed ID of the party whose key needs to be recovered.
    available_parties : list of int
        0-indexed IDs of parties that are present (must have >= threshold_t).
    shamir_shares : dict
        Output of generate_shamir_shares.
    threshold_t : int
        Minimum shares required for reconstruction.

    Returns
    -------
    OpenFHE PrivateKey
        The reconstructed secret key of the absent party.
    """
    assert len(available_parties) >= threshold_t, (
        f"Not enough parties: {len(available_parties)} available, "
        f"need {threshold_t}"
    )
    t_parties         = available_parties[:threshold_t]
    shares_for_absent = [shamir_shares[absent_party_id][p] for p in t_parties]
    sk_bytes          = shamir_reconstruct(shares_for_absent, t_parties)
    return deserialize_secret_key(sk_bytes)