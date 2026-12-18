# q-entropy

**Transparent, pre-flight entropy diagnostics for post-quantum cryptography pipelines.**

`Q-Entropy` is an open-source, non-black-box CLI tool designed to help developers, applied cryptographers, DevOps engineers, and researchers catch silent randomness failures—degraded sources, hashing-masked hardware faults, and VM/container restart seed reuse—before keys are minted.

> **Project Status:** Pre-launch / Early Proof of Concept (`v0.1`).  
> Currently tested against simulated fault streams and healthy baselines. **Not** a replacement for formal cryptographic lab certification (e.g., FIPS 140-3 / NIST SP 800-90B lab validation).

---

## Why `Q-Entropy`?

Teams migrating to post-quantum algorithms (such as ML-KEM, ML-DSA, and SLH-DSA) often treat upstream randomness as a black box. Cryptographic conditioning (like SHA-256) or cloud VM defaults can easily **mask** a failing hardware/QRNG source, making a degraded stream look healthy on the surface while reducing real unpredictability.

`Q-Entropy` shifts entropy hygiene from an opaque, lab-only afterthought into a lightweight, inspectable pre-flight check that catches problems early—without requiring a formal testing lab.

## Core Concept: Diagnostic Diffs

Instead of returning a single opaque `PASS`/`FAIL`, `q-entropy` emphasizes **paired raw-versus-conditioned diagnostic diffs**:

1. Measure the **raw** entropy stream directly from the source.
2. Measure the **conditioned** stream after post-processing.
3. Surface the **delta**—exposing how much work the conditioner is secretly doing to hide bias, drift, or correlation.

---

## Quick Start *(Prototype)*

```bash
# Clone the repository
git clone [https://github.com/](https://github.com/)<your-username>/q-entropy.git
cd q-entropy

# Create a virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run against a sample stream (update flags to match your current CLI)
python -m q_entropy --help
