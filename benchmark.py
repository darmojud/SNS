"""
MCC + Crypto Performance Benchmark Suite
Compatible with your existing crypto_utils.py and MCC server code.

Usage:
    python benchmark_mcc.py
"""

import time
import threading
import statistics
import os
import secrets
import struct
from crypto_utils import *
from mcc import (
    create_param_init_message,
    create_phase_1b_response,
    create_group_key_packet,
    create_broadcast_packet,
    create_shutdown_packet,
)

# ============================================================
# 1) PRIME GENERATION BENCHMARK
# ============================================================


def benchmark_prime_generation():
    print("\n========== PRIME GENERATION BENCHMARK ==========\n")

    bit_sizes = [512, 1024]

    print(f"{'Bits':<8} | {'Avg (s)':<8} | {'Min (s)':<8} | {'Max (s)':<8} | Runs")
    print("-" * 60)

    for bits in bit_sizes:
        runs = 3
        times = []

        # warmup
        generate_safe_prime_fast(bits)

        for i in range(runs - 1):
            start = time.time()
            generate_safe_prime_fast(bits)
            elapsed = time.time() - start
            times.append(elapsed)

        print(
            f"{bits:<8} | "
            f"{statistics.mean(times):<8.2f} | "
            f"{min(times):<8.2f} | "
            f"{max(times):<8.2f} | "
            f"{runs}"
        )


# ============================================================
# 2) MODULAR EXPONENTIATION BENCHMARK
# ============================================================


def benchmark_modexp():
    print("\n========== MODULAR EXPONENTIATION ==========\n")

    for bits in [512, 1024]:

        # ---- FIX HERE ----
        p, q = generate_safe_prime_fast(bits)  # unpack p and q
        # ------------------

        g = 2
        x = secrets.randbelow(p - 2) + 1

        N = 1000
        times = []

        # warmup
        modular_exponentiation(g, x, p)

        for _ in range(N):
            start = time.perf_counter()
            modular_exponentiation(g, x, p)
            times.append(time.perf_counter() - start)

        avg_ms = statistics.mean(times) * 1000
        print(f"{bits}-bit: {avg_ms:.2f} ms per op")


# ============================================================
# 3) ELGAMAL OPERATIONS (512-bit)
# ============================================================


def benchmark_elgamal():
    print("\n========== ELGAMAL OPERATIONS (512-bit) ==========\n")

    params = generate_elgamal_parameters(512)
    p, g = params["p"], params["g"]
    sk, pk = params["private_key"], params["public_key"]

    msg = 123456789

    def time_many(func, N=1000):
        start = time.perf_counter()
        for _ in range(N):
            func()
        T = time.perf_counter() - start
        return T / N, N / T  # avg time, ops/sec

    # Key gen (fresh params each time)
    t_kg, r_kg = time_many(lambda: generate_elgamal_parameters(512), 20)

    # Encrypt
    t_enc, r_enc = time_many(lambda: elgamal_encrypt(msg, pk, p, g))

    # Decrypt
    c1, c2 = elgamal_encrypt(msg, pk, p, g)
    t_dec, r_dec = time_many(lambda: elgamal_decrypt((c1, c2), sk, p))

    # Sign
    h = sha256_hash_int(b"test")
    t_sig, r_sig = time_many(lambda: elgamal_sign(h, sk, p, g))

    # Verify
    r, s = elgamal_sign(h, sk, p, g)
    t_ver, r_ver = time_many(lambda: elgamal_verify(h, (r, s), pk, p, g))

    print(f"KeyGen   : {t_kg*1000:.2f} ms | {r_kg:.0f} ops/s")
    print(f"Encrypt  : {t_enc*1000:.2f} ms | {r_enc:.0f} ops/s")
    print(f"Decrypt  : {t_dec*1000:.2f} ms | {r_dec:.0f} ops/s")
    print(f"Sign     : {t_sig*1000:.2f} ms | {r_sig:.0f} ops/s")
    print(f"Verify   : {t_ver*1000:.2f} ms | {r_ver:.0f} ops/s")


# ============================================================
# 4) PROTOCOL PHASE TIMING (512-bit)
# ============================================================


def benchmark_protocol_phases():
    print("\n========== PROTOCOL PHASE TIMING ==========\n")

    params = generate_elgamal_parameters(512)
    p, g = params["p"], params["g"]
    sk, pk = params["private_key"], params["public_key"]

    mcc_id = "MCC-TEST"
    drone_id = "DRONE-01"

    # ----- Phase 0 -----
    start = time.perf_counter()
    msg0 = create_param_init_message(p, g, 512, mcc_id, sk)
    t0 = time.perf_counter() - start

    # Fake Phase 1A data (simulate drone work)
    start = time.perf_counter()
    secret = secrets.randbits(256)
    c1, c2 = elgamal_encrypt(secret, pk, p, g)
    rn = secrets.token_bytes(32)
    ts = int(time.time()).to_bytes(8, "big")
    data = ts + rn + drone_id.encode() + int_to_bytes(c1) + int_to_bytes(c2)
    h = sha256_hash_int(data)
    r, s = elgamal_sign(h, sk, p, g)
    t1a = time.perf_counter() - start

    # ----- Phase 1B -----
    start = time.perf_counter()
    resp1b, rn_mcc, ts_mcc = create_phase_1b_response(secret, pk, sk, mcc_id, p, g)
    t1b = time.perf_counter() - start

    # ----- Phase 2 (HMAC only) -----
    session_key = derive_session_key(secret.to_bytes(32, "big"), ts, ts_mcc, rn, rn_mcc)
    start = time.perf_counter()
    hmac.new(session_key, b"test", hashlib.sha256).digest()
    t2 = time.perf_counter() - start

    # ----- Group Key (AES encrypt) -----
    start = time.perf_counter()
    create_group_key_packet(secrets.token_bytes(32), session_key)
    t3 = time.perf_counter() - start

    print(f"Phase 0 : {t0*1000:.2f} ms")
    print(f"Phase 1A: {t1a*1000:.2f} ms")
    print(f"Phase 1B: {t1b*1000:.2f} ms")
    print(f"Phase 2 : {t2*1000:.2f} ms")
    print(f"GroupKey: {t3*1000:.2f} ms")


# ============================================================
# 5) CONCURRENT AUTH SCALING (SIMULATED)
# ============================================================


def fake_auth_work():
    """Rough stand-in for your 12ms handshake."""
    time.sleep(0.012)


def real_auth_work():
    params = generate_elgamal_parameters(512)
    p, g = params["p"], params["g"]
    sk, pk = params["private_key"], params["public_key"]

    msg = 123456789
    c1, c2 = elgamal_encrypt(msg, pk, p, g)
    elgamal_decrypt((c1, c2), sk, p)


def benchmark_concurrency():
    print("\n========== CONCURRENCY SCALING ==========\n")

    for n in [1, 5, 10, 50]:
        threads = []
        start = time.perf_counter()

        for _ in range(n):
            t = threading.Thread(target=real_auth_work)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        total = time.perf_counter() - start
        print(
            f"{n} drones -> total {total*1000:.1f} ms | per drone {total/n*1000:.1f} ms"
        )


# ============================================================
# 6) PACKET SIZES
# ============================================================


def benchmark_packets():
    print("\n========== PACKET SIZES ==========\n")

    params = generate_elgamal_parameters(512)
    p, g = params["p"], params["g"]
    sk, pk = params["private_key"], params["public_key"]
    mcc_id = "MCC-TEST"

    msg0 = create_param_init_message(p, g, 512, mcc_id, sk)
    dummy_sk = secrets.token_bytes(32)
    pkt_gk = create_group_key_packet(secrets.token_bytes(32), dummy_sk)
    pkt_cmd = create_broadcast_packet("HELLO", secrets.token_bytes(32))
    pkt_sd = create_shutdown_packet(dummy_sk)

    print(f"Phase 0 size: {len(msg0)} bytes")
    print(f"GroupKey pkt : {len(pkt_gk)} bytes")
    print(f"Broadcast pkt: {len(pkt_cmd)} bytes")
    print(f"Shutdown pkt : {len(pkt_sd)} bytes")


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    benchmark_prime_generation()
    benchmark_modexp()
    benchmark_elgamal()
    benchmark_protocol_phases()
    benchmark_concurrency()
    benchmark_packets()
