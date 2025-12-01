#!/usr/bin/env python3

# ------------------------------------------------------------
# Project Metadata
# ------------------------------------------------------------
# Author      : James Dundon (C00295548)
# Date        : 30/11/2025
# Description : Cryptography Benchmarking Project
# ------------------------------------------------------------
# This script benchmarks the performance of:
#   • Symmetric encryption (AES‑GCM, ChaCha20‑Poly1305)
#   • Asymmetric encryption (RSA‑OAEP)
#   • Digital signatures (RSA‑PSS, DSA, ECDSA)
#   • Key generation times (RSA, DSA, ECC)
# All results are written as CSV files inside the 'results/' directory.
# ------------------------------------------------------------

# System specifications (for reference)
#   • CPU : 13th Gen Intel i7‑13700K
#   • GPU : NVIDIA RTX 3060
#   • RAM : 48 GB
#   • OS  : Windows 11
#   • Python version : 3.11.9
#   • cryptography library version : 46.0.3

import os
import time
import csv
from pathlib import Path
import statistics
import pandas as pd
import matplotlib.pyplot as plt

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------
# Number of repetitions per benchmark (first run excluded from averaging)
N_RUNS = 10

# Plaintext size for symmetric encryption benchmarks (10 KiB)
PLAINTEXT_SIZE = 10 * 1024

# Directory where CSV result files will be stored
OUT_DIR = Path("results")
OUT_DIR.mkdir(exist_ok=True)

# Security levels (in bits) used throughout the benchmarks
SECURITY_LEVELS = [80, 112, 128, 192, 256]

# RSA key sizes mapped to security levels
RSA_KEY_SIZES = {
    80: 1024,
    112: 2048,
    128: 3072,
    192: 4096,
    256: 8192,
}

# DSA key sizes (some levels unsupported)
DSA_KEY_SIZES = {
    80: 1024,
    112: 2048,
    128: 3072,
    192: None,
    256: None,
}

# ECC curves mapped to security levels
ECC_CURVES = {
    80: ec.SECP192R1(),
    112: ec.SECP224R1(),
    128: ec.SECP256R1(),
    192: ec.SECP384R1(),
    256: ec.SECP521R1(),
}

# AES key sizes (in bits)
AES_KEY_SIZES = [128, 192, 256]

# ------------------------------------------------------------
# Helper Functions
# ------------------------------------------------------------

def mean_excluding_first(values):
    """Return the mean of a list, ignoring the first element (warm‑up run)."""
    values = [v for v in values if v is not None]
    if len(values) <= 1:
        return None
    return statistics.mean(values[1:])


def time_function(fn, *args, **kwargs):
    """Measure execution time of *fn* and return (result, elapsed_seconds)."""
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    t1 = time.perf_counter()
    return result, (t1 - t0)


def print_header(title):
    """Print a stylized header for a section."""
    print(f"\n{'=' * 60}")
    print(f"{title:^60}")
    print(f"{'=' * 60}")


def print_table_header(headers, widths):
    """Print a formatted table header given column names and widths."""
    header_str = " | ".join(f"{h:<{w}}" for h, w in zip(headers, widths))
    print("-" * len(header_str))
    print(header_str)
    print("-" * len(header_str))


def print_table_row(values, widths):
    """Print a formatted table row given values and column widths."""
    row_str = " | ".join(f"{str(v):<{w}}" for v, w in zip(values, widths))
    print(row_str)

# ------------------------------------------------------------
# Benchmark: Key Generation
# ------------------------------------------------------------

def bench_keygen():
    """Benchmark RSA, DSA, and ECC key‑pair generation.
    Results are saved to 'keygen_results.csv'."""
    rows = []
    headers = ["Algorithm", "Security Level", "Parameter", "Avg Time (s)"]
    widths = [10, 15, 15, 15]
    print_table_header(headers, widths)
    for sec in SECURITY_LEVELS:
        # RSA
        rsa_size = RSA_KEY_SIZES.get(sec)
        if rsa_size:
            times = []
            for i in range(N_RUNS):
                try:
                    _, t = time_function(
                        rsa.generate_private_key,
                        public_exponent=65537,
                        key_size=rsa_size,
                    )
                except Exception:
                    t = None
                times.append(t)
                rows.append(["RSA", sec, rsa_size, i + 1, t])
            avg = mean_excluding_first(times)
            if avg is not None:
                print_table_row(["RSA", f"{sec} bits", f"{rsa_size} bits", f"{avg:.6f}"], widths)
        # DSA
        dsa_size = DSA_KEY_SIZES.get(sec)
        if dsa_size:
            times = []
            for i in range(N_RUNS):
                try:
                    _, t = time_function(dsa.generate_private_key, key_size=dsa_size)
                except Exception:
                    t = None
                times.append(t)
                rows.append(["DSA", sec, dsa_size, i + 1, t])
            avg = mean_excluding_first(times)
            if avg is not None:
                print_table_row(["DSA", f"{sec} bits", f"{dsa_size} bits", f"{avg:.6f}"], widths)
        # ECC
        curve = ECC_CURVES.get(sec)
        if curve:
            times = []
            for i in range(N_RUNS):
                try:
                    _, t = time_function(ec.generate_private_key, curve)
                except Exception:
                    t = None
                times.append(t)
                rows.append(["ECC", sec, curve.name, i + 1, t])
            avg = mean_excluding_first(times)
            if avg is not None:
                print_table_row(["ECC", f"{sec} bits", curve.name, f"{avg:.6f}"], widths)
    # Write CSV
    file = OUT_DIR / "keygen_results.csv"
    with file.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "security_bits", "param", "run", "time_sec"])
        for alg, sec, param, run, t in rows:
            w.writerow([alg, sec, param, run, "" if t is None else f"{t:.6f}"])
    print(f"[+] Key generation results saved to {file}")

# ------------------------------------------------------------
# Benchmark: Symmetric Encryption
# ------------------------------------------------------------

def bench_symmetric():
    """Benchmark AES‑GCM and ChaCha20‑Poly1305 encryption/decryption.
    Results are saved to 'symmetric_results.csv'."""
    rows = []
    plaintext = os.urandom(PLAINTEXT_SIZE)
    headers = ["Algorithm", "Key Size", "Operation", "Avg Time (s)"]
    widths = [20, 10, 10, 15]
    print_table_header(headers, widths)
    for key_bits in AES_KEY_SIZES:
        key_bytes = key_bits // 8
        # AES‑GCM
        aes_key = os.urandom(key_bytes)
        aesgcm = AESGCM(aes_key)
        enc_times, dec_times = [], []
        for i in range(N_RUNS):
            nonce = os.urandom(12)
            def do_encrypt():
                return aesgcm.encrypt(nonce, plaintext, None)
            ct, t_enc = time_function(do_encrypt)
            def do_decrypt():
                return aesgcm.decrypt(nonce, ct, None)
            pt, t_dec = time_function(do_decrypt)
            assert pt == plaintext
            enc_times.append(t_enc)
            dec_times.append(t_dec)
            rows.append(["AES-GCM", key_bits, "encrypt", i + 1, t_enc])
            rows.append(["AES-GCM", key_bits, "decrypt", i + 1, t_dec])
        print_table_row(["AES-GCM", f"{key_bits} bits", "Encrypt", f"{mean_excluding_first(enc_times):.6f}"], widths)
        print_table_row(["AES-GCM", f"{key_bits} bits", "Decrypt", f"{mean_excluding_first(dec_times):.6f}"], widths)
        # ChaCha20‑Poly1305 (fixed 256‑bit key)
        ch_key = os.urandom(32)
        ch = ChaCha20Poly1305(ch_key)
        enc_times, dec_times = [], []
        for i in range(N_RUNS):
            nonce = os.urandom(12)
            def do_encrypt():
                return ch.encrypt(nonce, plaintext, None)
            ct, t_enc = time_function(do_encrypt)
            def do_decrypt():
                return ch.decrypt(nonce, ct, None)
            pt, t_dec = time_function(do_decrypt)
            assert pt == plaintext
            enc_times.append(t_enc)
            dec_times.append(t_dec)
            rows.append(["ChaCha20-Poly1305", 256, "encrypt", i + 1, t_enc])
            rows.append(["ChaCha20-Poly1305", 256, "decrypt", i + 1, t_dec])
        print_table_row(["ChaCha20-Poly1305", "256 bits", "Encrypt", f"{mean_excluding_first(enc_times):.6f}"], widths)
        print_table_row(["ChaCha20-Poly1305", "256 bits", "Decrypt", f"{mean_excluding_first(dec_times):.6f}"], widths)
    # Write CSV
    file = OUT_DIR / "symmetric_results.csv"
    with file.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "key_bits", "operation", "run", "time_sec"])
        for alg, key_bits, op, run, t in rows:
            w.writerow([alg, key_bits, op, run, f"{t:.6f}"])
    print(f"[+] Symmetric results saved to {file}")

# ------------------------------------------------------------
# Benchmark: RSA Encryption (OAEP)
# ------------------------------------------------------------

def bench_rsa_encryption():
    """Benchmark RSA‑OAEP encryption/decryption across supported key sizes.
    Results are saved to 'rsa_enc_results.csv'."""
    rows = []
    message = os.urandom(32)
    headers = ["Algorithm", "Key Size", "Operation", "Avg Time (s)"]
    widths = [15, 15, 15, 15]
    print_table_header(headers, widths)
    for sec in SECURITY_LEVELS:
        key_size = RSA_KEY_SIZES.get(sec)
        if not key_size:
            continue
        try:
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        except Exception:
            continue
        public_key = private_key.public_key()
        enc_times, dec_times = [], []
        for i in range(N_RUNS):
            def do_encrypt():
                return public_key.encrypt(
                    message,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
            try:
                ct, t_enc = time_function(do_encrypt)
            except ValueError:
                break
            def do_decrypt():
                return private_key.decrypt(
                    ct,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
            pt, t_dec = time_function(do_decrypt)
            assert pt == message
            enc_times.append(t_enc)
            dec_times.append(t_dec)
            rows.append(["RSA-OAEP", key_size, "encrypt", i + 1, t_enc])
            rows.append(["RSA-OAEP", key_size, "decrypt", i + 1, t_dec])
        if enc_times and dec_times:
            print_table_row(["RSA-OAEP", f"{key_size} bits", "Encrypt", f"{mean_excluding_first(enc_times):.6f}"], widths)
            print_table_row(["RSA-OAEP", f"{key_size} bits", "Decrypt", f"{mean_excluding_first(dec_times):.6f}"], widths)
        else:
            print(f"[!] Skipped RSA {key_size} due to encryption failure")
    file = OUT_DIR / "rsa_enc_results.csv"
    with file.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "key_bits", "operation", "run", "time_sec"])
        for alg, key_bits, op, run, t in rows:
            w.writerow([alg, key_bits, op, run, f"{t:.6f}"])
    print(f"[+] RSA encryption results saved to {file}")

# ------------------------------------------------------------
# Benchmark: Digital Signatures
# ------------------------------------------------------------

def bench_signatures():
    """Benchmark signing and verification for RSA‑PSS, DSA, and ECDSA.
    Results are saved to 'signature_results.csv'."""
    rows = []
    message = os.urandom(128)
    headers = ["Algorithm", "Parameter", "Operation", "Avg Time (s)"]
    widths = [10, 20, 10, 15]
    print_table_header(headers, widths)
    for sec in SECURITY_LEVELS:
        # RSA‑PSS
        rsa_size = RSA_KEY_SIZES.get(sec)
        if rsa_size:
            try:
                rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=rsa_size)
            except Exception:
                rsa_priv = None
            if rsa_priv:
                rsa_pub = rsa_priv.public_key()
                sign_times, verify_times = [], []
                for i in range(N_RUNS):
                    def do_sign():
                        return rsa_priv.sign(
                            message,
                            padding.PSS(
                                mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH,
                            ),
                            hashes.SHA256(),
                        )
                    sig, t_sign = time_function(do_sign)
                    def do_verify():
                        rsa_pub.verify(
                            sig,
                            message,
                            padding.PSS(
                                mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH,
                            ),
                            hashes.SHA256(),
                        )
                    _, t_verify = time_function(do_verify)
                    sign_times.append(t_sign)
                    verify_times.append(t_verify)
                    rows.append(["RSA-PSS", rsa_size, "sign", i + 1, t_sign])
                    rows.append(["RSA-PSS", rsa_size, "verify", i + 1, t_verify])
                print_table_row(["RSA-PSS", f"{rsa_size} bits", "Sign", f"{mean_excluding_first(sign_times):.6f}"], widths)
                print_table_row(["RSA-PSS", f"{rsa_size} bits", "Verify", f"{mean_excluding_first(verify_times):.6f}"], widths)
        # DSA
        dsa_size = DSA_KEY_SIZES.get(sec)
        if dsa_size:
            try:
                dsa_priv = dsa.generate_private_key(key_size=dsa_size)
            except Exception:
                dsa_priv = None
            if dsa_priv:
                dsa_pub = dsa_priv.public_key()
                sign_times, verify_times = [], []
                for i in range(N_RUNS):
                    def do_sign():
                        return dsa_priv.sign(message, hashes.SHA256())
                    sig, t_sign = time_function(do_sign)
                    def do_verify():
                        dsa_pub.verify(sig, message, hashes.SHA256())
                    _, t_verify = time_function(do_verify)
                    sign_times.append(t_sign)
                    verify_times.append(t_verify)
                    rows.append(["DSA", dsa_size, "sign", i + 1, t_sign])
                    rows.append(["DSA", dsa_size, "verify", i + 1, t_verify])
                print_table_row(["DSA", f"{dsa_size} bits", "Sign", f"{mean_excluding_first(sign_times):.6f}"], widths)
                print_table_row(["DSA", f"{dsa_size} bits", "Verify", f"{mean_excluding_first(verify_times):.6f}"], widths)
        # ECDSA
        curve = ECC_CURVES.get(sec)
        if curve:
            try:
                ecc_priv = ec.generate_private_key(curve)
            except Exception:
                ecc_priv = None
            if ecc_priv:
                ecc_pub = ecc_priv.public_key()
                sign_times, verify_times = [], []
                for i in range(N_RUNS):
                    def do_sign():
                        return ecc_priv.sign(message, ec.ECDSA(hashes.SHA256()))
                    sig, t_sign = time_function(do_sign)
                    def do_verify():
                        ecc_pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
                    _, t_verify = time_function(do_verify)
                    sign_times.append(t_sign)
                    verify_times.append(t_verify)
                    rows.append(["ECDSA", curve.name, "sign", i + 1, t_sign])
                    rows.append(["ECDSA", curve.name, "verify", i + 1, t_verify])
                print_table_row(["ECDSA", curve.name, "Sign", f"{mean_excluding_first(sign_times):.6f}"], widths)
                print_table_row(["ECDSA", curve.name, "Verify", f"{mean_excluding_first(verify_times):.6f}"], widths)
    file = OUT_DIR / "signature_results.csv"
    with file.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "param", "operation", "run", "time_sec"])
        for alg, param, op, run, t in rows:
            w.writerow([alg, param, op, run, f"{t:.6f}"])
    print(f"[+] Signature results saved to {file}")

# ------------------------------------------------------------
# Plotting Helpers (from make_plots.py)
# ------------------------------------------------------------
RESULTS_DIR = OUT_DIR

def load_csv(name):
    return pd.read_csv(RESULTS_DIR / name)

def save_fig(name):
    out = RESULTS_DIR / name
    plt.tight_layout()
    plt.savefig(out, dpi=300)
    plt.close()
    print(f"Saved {out}")

def plot_keygen():
    df = load_csv("keygen_results.csv")
    df = df.dropna(subset=["time_sec"])
    df["time_ms"] = df["time_sec"] * 1000
    grp = df.groupby(["algorithm", "security_bits"])["time_ms"].mean().reset_index()
    plt.figure()
    for alg in ["RSA", "DSA", "ECC"]:
        sub = grp[grp["algorithm"] == alg]
        if not sub.empty:
            plt.plot(sub["security_bits"], sub["time_ms"], marker="o", label=alg)
    plt.yscale("log")
    plt.xlabel("Security level (bits)")
    plt.ylabel("Time (ms) — log scale")
    plt.title("Key Pair Generation")
    plt.grid(True, which="both", linestyle="--")
    plt.legend()
    save_fig("plot_keygen.png")

def plot_symmetric():
    df = load_csv("symmetric_results.csv")
    df = df.dropna(subset=["time_sec"])
    df["time_ms"] = df["time_sec"] * 1000
    # Encryption
    enc = df[df["operation"] == "encrypt"]
    plt.figure()
    for alg in enc["algorithm"].unique():
        sub = enc[enc["algorithm"] == alg]
        plt.plot(sub["key_bits"], sub["time_ms"], marker="o", label=alg)
    plt.xlabel("Key size (bits)")
    plt.ylabel("Time (ms)")
    plt.title("Symmetric Encryption (AES & ChaCha20)")
    plt.grid(True, linestyle="--")
    plt.legend()
    save_fig("plot_symmetric_enc.png")
    # Decryption
    dec = df[df["operation"] == "decrypt"]
    plt.figure()
    for alg in dec["algorithm"].unique():
        sub = dec[dec["algorithm"] == alg]
        plt.plot(sub["key_bits"], sub["time_ms"], marker="o", label=alg)
    plt.xlabel("Key size (bits)")
    plt.ylabel("Time (ms)")
    plt.title("Symmetric Decryption (AES & ChaCha20)")
    plt.grid(True, linestyle="--")
    plt.legend()
    save_fig("plot_symmetric_dec.png")

def plot_rsa_enc():
    df = load_csv("rsa_enc_results.csv")
    df = df.dropna(subset=["time_sec"])
    df["time_ms"] = df["time_sec"] * 1000
    enc = df[df["operation"] == "encrypt"].groupby("key_bits")["time_ms"].mean().reset_index()
    dec = df[df["operation"] == "decrypt"].groupby("key_bits")["time_ms"].mean().reset_index()
    plt.figure()
    plt.plot(enc["key_bits"], enc["time_ms"], marker="o", label="Encrypt")
    plt.plot(dec["key_bits"], dec["time_ms"], marker="s", label="Decrypt")
    plt.xlabel("RSA key size (bits)")
    plt.ylabel("Time (ms)")
    plt.title("RSA Encryption & Decryption")
    plt.grid(True, linestyle="--")
    plt.legend()
    save_fig("plot_rsa_enc_dec.png")

def plot_signatures():
    df = load_csv("signature_results.csv")
    df = df.dropna(subset=["time_sec"])
    df["time_ms"] = df["time_sec"] * 1000
    df = df.sort_values(by=["algorithm", "param"])
    for op in ["sign", "verify"]:
        sub = df[df["operation"] == op]
        plt.figure()
        for alg in sub["algorithm"].unique():
            s2 = sub[sub["algorithm"] == alg]
            means = s2.groupby("param")["time_ms"].mean().reset_index()
            plt.plot(means["param"], means["time_ms"], marker="o", label=alg)
        plt.xlabel("Security level (param)")
        plt.ylabel("Time (ms)")
        plt.title(f"Digital Signatures — {op.capitalize()}")
        plt.grid(True, linestyle="--")
        plt.legend()
        save_fig(f"plot_signatures_{op}.png")

# ------------------------------------------------------------
# Main Execution (combined benchmarks and plots)
# ------------------------------------------------------------

def main():
    """Run all benchmarks, generate CSVs, and produce plots."""
    print_header("Key generation benchmark")
    bench_keygen()
    print_header("Symmetric encryption benchmark")
    bench_symmetric()
    print_header("RSA encryption benchmark")
    bench_rsa_encryption()
    print_header("Signature benchmark")
    bench_signatures()
    # Generate plots
    print_header("Generating plots")
    plot_keygen()
    plot_symmetric()
    plot_rsa_enc()
    plot_signatures()
    print("\nAll done. CSV files and plots are located inside the 'results/' directory.")

if __name__ == "__main__":
    main()
