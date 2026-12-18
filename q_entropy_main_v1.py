#!/usr/bin/env python3
"""q-entropy-audit v0.1 — Lightweight entropy & QRNG fault-auditing prototype."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

import numpy as np


@dataclass
class AuditReport:
    """Summary metrics and status for a single audited byte stream."""

    label: str
    stage: str
    mode: str
    num_bytes: int
    mcv_h_min_per_byte: float
    max_run_len: int
    lag1_corr: float
    unique_32b_seeds: int
    total_32b_seeds: int
    seed_collisions: int
    status: str
    reasons: List[str]


def mcv_min_entropy(data: np.ndarray) -> float:
    """Compute Most Common Value (MCV) min-entropy in bits per byte (0..8)."""
    if data.size == 0:
        return 0.0
    _, counts = np.unique(data, return_counts=True)
    p_max = float(np.max(counts)) / float(data.size)
    return 0.0 if p_max <= 0.0 else float(-np.log2(p_max))


def max_run_length(data: np.ndarray) -> int:
    """Return the longest run of consecutive identical byte values."""
    if data.size == 0:
        return 0
    longest = 1
    current = 1
    for i in range(1, data.size):
        if data[i] == data[i - 1]:
            current += 1
            if current > longest:
                longest = current
        else:
            current = 1
    return longest


def lag1_correlation(data: np.ndarray) -> float:
    """Compute Pearson correlation between consecutive bytes x[t] and x[t+1]."""
    if data.size < 2:
        return 0.0
    x = data[:-1].astype(np.float64)
    y = data[1:].astype(np.float64)
    x_dev = x - np.mean(x)
    y_dev = y - np.mean(y)
    denom = float(np.sqrt(np.sum(x_dev ** 2) * np.sum(y_dev ** 2)))
    if denom == 0.0:
        return 0.0
    return float(np.sum(x_dev * y_dev) / denom)


def check_mlkem_seeds(data: np.ndarray, seed_size: int = 32) -> Tuple[int, int, int]:
    """Slice stream into candidate seeds (e.g., 32-byte ML-KEM seeds) and check uniqueness."""
    total_seeds = int(data.size // seed_size)
    if total_seeds == 0:
        return 0, 0, 0
    raw_bytes = data[: total_seeds * seed_size].tobytes()
    seeds = [
        raw_bytes[i * seed_size : (i + 1) * seed_size] for i in range(total_seeds)
    ]
    unique_seeds = len(set(seeds))
    collisions = total_seeds - unique_seeds
    return unique_seeds, total_seeds, collisions


def try_optional_pqc_smoke_test() -> Optional[str]:
    """Optionally run a quick PQC seed smoke test if a supported library is installed."""
    try:
        import pqcrypto.kem.ml_kem_768 as ml_kem  # type: ignore[import-not-found]

        seed = os.urandom(64)
        # Exercise keygen if exposed by the installed version; keep non-fatal if API differs.
        if hasattr(ml_kem, "generate_keypair"):
            ml_kem.generate_keypair()
            return f"pqcrypto ml_kem_768 smoke test OK (seed sample={seed[:4].hex()}...)"
    except Exception:
        return None
    return None


# --- Simulated QRNG & Failure-Mode Generators ---


def gen_healthy_stream(num_bytes: int = 4096) -> np.ndarray:
    """Baseline uniform bytes from OS CSPRNG."""
    return np.frombuffer(os.urandom(num_bytes), dtype=np.uint8)


def gen_degraded_stream(num_bytes: int = 4096, seed: int = 42) -> np.ndarray:
    """Simulated degraded QRNG: heavy bias + periodic modulation/drift."""
    rng = np.random.default_rng(seed)
    t = np.arange(num_bytes, dtype=np.float64)
    ripple = 45.0 * np.sin(2.0 * np.pi * t / 16.0)
    skewed = rng.binomial(n=15, p=0.18, size=num_bytes) * 14.0 + ripple + 30.0
    return np.clip(np.rint(skewed), 0, 255).astype(np.uint8)


def gen_hash_masked_stream(raw_degraded: np.ndarray) -> np.ndarray:
    """Simulated 'over-sanitized' stream: hashes degraded raw data into SHA-256 blocks."""
    out = bytearray()
    raw_bytes = raw_degraded.tobytes()
    block_size = 32
    for offset in range(0, len(raw_bytes), block_size):
        chunk = raw_bytes[offset : offset + block_size]
        out.extend(hashlib.sha256(chunk).digest())
    return np.frombuffer(bytes(out), dtype=np.uint8)


def gen_restart_collision_stream(num_restarts: int = 16, seed_bytes: int = 32) -> np.ndarray:
    """Simulated restart/boot fault: reuses a fixed seed across simulated reboots."""
    repeated_seed = os.urandom(seed_bytes)
    # Mix a tiny boot counter into trailing bytes so naive whole-stream checks vary slightly
    chunks: List[bytes] = []
    for boot_idx in range(num_restarts):
        tail = bytes([boot_idx]) * (seed_bytes - 1) if seed_bytes > 1 else bytes([boot_idx])
        # First 32 bytes stay identical across restarts to simulate stale/repeated seed state
        block = repeated_seed[:32] + tail
        chunks.append(block[:seed_bytes])
    return np.frombuffer(b"".join(chunks), dtype=np.uint8)


def evaluate_stream(
    label: str,
    data: np.ndarray,
    stage: str = "raw",
    mode: str = "sequential",
    raw_reference_h_min: Optional[float] = None,
) -> AuditReport:
    """Compute entropy & fault indicators and classify stream health."""
    h_min = mcv_min_entropy(data)
    run_len = max_run_length(data)
    lag1 = lag1_correlation(data)
    uniq_seeds, tot_seeds, collisions = check_mlkem_seeds(data, seed_size=32)

    reasons: List[str] = []
    severity = "OK"

    def raise_to(level: str, msg: str) -> None:
        nonlocal severity
        reasons.append(msg)
        if level == "FAIL":
            severity = "FAIL"
        elif level == "WARN" and severity != "FAIL":
            severity = "WARN"

    if data.size < 64:
        raise_to("WARN", "small sample size (<64 bytes); estimates have wide uncertainty")

    if collisions > 0:
        raise_to("FAIL", f"{collisions}/{tot_seeds} duplicate 32-byte seeds detected")

    if h_min < 5.5:
        raise_to("FAIL", f"low MCV min-entropy ({h_min:.2f} bits/byte < 5.50 floor)")
    elif h_min < 7.2:
        raise_to("WARN", f"moderate MCV min-entropy ({h_min:.2f} bits/byte)")

    if run_len >= 6:
        raise_to("WARN", f"long repeated-byte run ({run_len} consecutive identical bytes)")

    if abs(lag1) >= 0.15:
        raise_to("WARN", f"elevated lag-1 autocorrelation (r={lag1:+.3f})")

    if (
        stage == "conditioned"
        and raw_reference_h_min is not None
        and raw_reference_h_min < 5.5
        and h_min >= 7.0
    ):
        raise_to(
            "WARN",
            f"conditioned output looks healthy ({h_min:.2f} b/B) while raw source was degraded ({raw_reference_h_min:.2f} b/B)",
        )

    if not reasons:
        reasons.append("within basic v0.1 thresholds")

    return AuditReport(
        label=label,
        stage=stage,
        mode=mode,
        num_bytes=int(data.size),
        mcv_h_min_per_byte=h_min,
        max_run_len=run_len,
        lag1_corr=lag1,
        unique_32b_seeds=uniq_seeds,
        total_32b_seeds=tot_seeds,
        seed_collisions=collisions,
        status=severity,
        reasons=reasons,
    )


def print_reports(reports: Iterable[AuditReport]) -> bool:
    """Print formatted report table and return True if any FAIL occurred."""
    report_list = list(reports)
    any_fail = False

    header = (
        f"{'STREAM':<22} {'STAGE':<11} {'MODE':<10} "
        f"{'H_MIN(b/B)':>10} {'MAX_RUN':>7} {'LAG1_R':>8} {'SEED_DUP':>8} {'STATUS':<6}"
    )
    print("\nq-entropy-audit v0.1 Report")
    print("=" * len(header))
    print(header)
    print("-" * len(header))

    for r in report_list:
        if r.status == "FAIL":
            any_fail = True
        print(
            f"{r.label:<22} {r.stage:<11} {r.mode:<10} "
            f"{r.mcv_h_min_per_byte:>10.2f} {r.max_run_len:>7d} {r.lag1_corr:>+8.3f} "
            f"{r.seed_collisions:>8d} {r.status:<6}"
        )
        print(f"  -> {'; '.join(r.reasons)}")

    print("=" * len(header))
    return any_fail


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit.py",
        description="Prototype entropy & fault auditor for QRNGs and PQC key seeding.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo_p = subparsers.add_parser("demo", help="Run built-in simulated fault-injection suite.")
    demo_p.add_argument("--bytes", type=int, default=4096, help="Sample size per stream (default: 4096).")

    file_p = subparsers.add_parser("file", help="Audit a binary file.")
    file_p.add_argument("path", help="Path to binary sample file.")
    file_p.add_argument("--label", default="file_input", help="Stream label for report.")
    file_p.add_argument(
        "--stage",
        choices=["raw", "conditioned"],
        default="raw",
        help="Whether bytes are raw or post-conditioned.",
    )
    file_p.add_argument(
        "--mode",
        choices=["sequential", "restart"],
        default="sequential",
        help="Capture mode (sequential or restart).",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    pqc_note = try_optional_pqc_smoke_test()
    if pqc_note:
        print(f"[info] {pqc_note}")

    if args.command == "demo":
        n = max(64, int(args.bytes))
        healthy = gen_healthy_stream(n)
        degraded = gen_degraded_stream(n)
        masked = gen_hash_masked_stream(degraded)
        restart_dup = gen_restart_collision_stream(num_restarts=16, seed_bytes=32)

        rep_healthy = evaluate_stream("os_urandom_baseline", healthy, stage="conditioned", mode="sequential")
        rep_degraded = evaluate_stream("degraded_qrng_raw", degraded, stage="raw", mode="sequential")
        rep_masked = evaluate_stream(
            "sha256_masked_raw",
            masked,
            stage="conditioned",
            mode="sequential",
            raw_reference_h_min=rep_degraded.mcv_h_min_per_byte,
        )
        rep_restart = evaluate_stream("restart_seed_reuse", restart_dup, stage="raw", mode="restart")

        has_fail = print_reports([rep_healthy, rep_degraded, rep_masked, rep_restart])
        return 1 if has_fail else 0

    if args.command == "file":
        with open(args.path, "rb") as f:
            buf = f.read()
        arr = np.frombuffer(buf, dtype=np.uint8)
        report = evaluate_stream(args.label, arr, stage=args.stage, mode=args.mode)
        has_fail = print_reports([report])
        return 1 if has_fail else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())