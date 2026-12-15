import hashlib
import custom_hashlib

# ! Main Function & Test Cases:


def run_tests():
    message = b"Security & Cryptography - SCU 2026"
    secret_key = b"scu_crypto_key_2026"

    print("=== [1] Standard Unkeyed Hash ===")
    print("BLAKE2b Custom:", custom_hashlib.blake2b(message, digest_size=32))
    print("BLAKE2b Orig:  ", hashlib.blake2b(message, digest_size=32).hexdigest())
    print("BLAKE2s Custom:", custom_hashlib.blake2s(message, digest_size=32))
    print("BLAKE2s Orig:  ", hashlib.blake2s(message, digest_size=32).hexdigest())

    print("\n=== [2] Built-in Keyed MAC ===")
    mac_2b_custom = custom_hashlib.blake2b(message, key=secret_key, digest_size=32)
    mac_2b_orig = hashlib.blake2b(message, key=secret_key, digest_size=32).hexdigest()
    mac_2s_custom = custom_hashlib.blake2s(message, key=secret_key, digest_size=32)
    mac_2s_orig = hashlib.blake2s(message, key=secret_key, digest_size=32).hexdigest()

    print("BLAKE2b Custom MAC:", mac_2b_custom)
    print("BLAKE2b Orig MAC:  ", mac_2b_orig)
    print("BLAKE2s Custom MAC:", mac_2s_custom)
    print("BLAKE2s Orig MAC:  ", mac_2s_orig)

    print("\n=== [3] Avalanche Effect ('6' -> '7') ===")
    msg_changed = b"Security & Cryptography - SCU 2025"
    print("BLAKE2b Custom:", custom_hashlib.blake2b(msg_changed, digest_size=32))
    print("BLAKE2b Orig:  ", hashlib.blake2b(msg_changed, digest_size=32).hexdigest())
    print("BLAKE2s Custom:", custom_hashlib.blake2s(msg_changed, digest_size=32))
    print("BLAKE2s Orig:  ", hashlib.blake2s(msg_changed, digest_size=32).hexdigest())

    print("\n=== [4] Tampering Check ===")
    tampered_msg = b"Security & Cryptography - SCU 2026 (modified)"
    rep_2b_custom = custom_hashlib.blake2b(tampered_msg, key=secret_key, digest_size=32)
    rep_2b_orig = hashlib.blake2b(
        tampered_msg, key=secret_key, digest_size=32
    ).hexdigest()
    rep_2s_custom = custom_hashlib.blake2s(tampered_msg, key=secret_key, digest_size=32)
    rep_2s_orig = hashlib.blake2s(
        tampered_msg, key=secret_key, digest_size=32
    ).hexdigest()

    print(
        "BLAKE2b Check (Custom vs Orig):",
        custom_hashlib.is_equal(mac_2b_custom, rep_2b_custom),
        "vs",
        custom_hashlib.is_equal(mac_2b_orig, rep_2b_orig),
    )
    print(
        "BLAKE2s Check (Custom vs Orig):",
        custom_hashlib.is_equal(mac_2s_custom, rep_2s_custom),
        "vs",
        custom_hashlib.is_equal(mac_2s_orig, rep_2s_orig),
    )

    print("\n=== [5] Invalid Input (Oversized Key) ===")
    for name, fn, bad_key in [
        ("BLAKE2b Custom", custom_hashlib.blake2b, b"K" * 70),
        ("BLAKE2b Orig  ", lambda m, key: hashlib.blake2b(m, key=key), b"K" * 70),
        ("BLAKE2s Custom", custom_hashlib.blake2s, b"K" * 40),
        ("BLAKE2s Orig  ", lambda m, key: hashlib.blake2s(m, key=key), b"K" * 40),
    ]:
        try:
            fn(message, key=bad_key)
        except ValueError as err:
            print(f"{name} Error:", err)


if __name__ == "__main__":
    run_tests()
