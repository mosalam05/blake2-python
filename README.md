# Simple BLAKE2 Python Implementation

A simple, pure Python implementation of the BLAKE2b and BLAKE2s cryptographic hash functions (RFC 7693), created for the Security & Cryptography academic course at the Faculty of Computers and Informatics, Suez Canal University (SCU). The core logic relies only on Python's built-in `struct` module for byte packing and unpacking.

## Project Structure

- `custom_hashlib.py`: Contains the core BLAKE2 compression function, initialization vectors (`IV_B`, `IV_S`), permutation schedule (`SIGMA`), quarter-round mixing (`G_STEPS`), and the public functions `blake2b`, `blake2s`, and `is_equal`.
- `main.py`: Verification script that tests the custom implementation against Python's standard `hashlib` module.

## Features

- Supports both **BLAKE2b** (64-bit words, up to 64-byte digest) and **BLAKE2s** (32-bit words, up to 32-byte digest).
- Variable digest sizes (`1` to `64` bytes for BLAKE2b, `1` to `32` bytes for BLAKE2s).
- Built-in keyed hashing (MAC) without requiring an external HMAC layer.
- Constant-time comparison (`is_equal`) to prevent timing side-channel attacks.

## Usage

```python
import custom_hashlib

message = b"Security & Cryptography - SCU 2026"
key = b"scu_crypto_key_2026"

# Unkeyed hash
digest = custom_hashlib.blake2b(message, digest_size=32)

# Keyed MAC
mac = custom_hashlib.blake2s(message, key=key, digest_size=32)
```

## Running Tests

Run `main.py` with Python 3 (no external libraries required):

```bash
python main.py
```

The script checks five cases against `hashlib`:
1. **Standard Unkeyed Hash**: Output parity for BLAKE2b and BLAKE2s.
2. **Keyed Hashing (MAC)**: Secret key integration and authentication tag generation.
3. **Avalanche Effect**: Single-character input change producing a completely different hash.
4. **Tampering Check**: Detecting modified messages using constant-time comparison.
5. **Input Validation**: Raising `ValueError` when key lengths exceed algorithm limits (64 bytes for BLAKE2b, 32 bytes for BLAKE2s).