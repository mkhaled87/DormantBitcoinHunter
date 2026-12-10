# 🪙 Dormant Bitcoin Hunter

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/mkhaled87/DormantBitcoinHunter/pulls)

An educational, multi-process Bitcoin private key generator and dormant address hunter written in Python.

**Dormant Bitcoin Hunter** generates random 256-bit Bitcoin private keys, derives both their **compressed and uncompressed** public addresses (legacy P2PKH), and matches them in real time against a target dataset of ~42,400 high-value dormant Bitcoin addresses (derived from early Bitcoin blocks and the [BitInfoCharts Dormant List](https://bitinfocharts.com/top-100-dormant_8y-bitcoin-addresses.html)). If a match is found, it queries the live blockchain balance, writes the key pair to disk, and can optionally dispatch an instant email alert via SMTP.

> This project is inspired by [Henshall/BitcoinPrivateKeyHunter](https://github.com/Henshall/BitcoinPrivateKeyHunter) and [dodiitt/bitcoin_finder_python](https://github.com/dodiitt/bitcoin_finder_python), with enhancements for correctness and multiprocessing throughput.

---

> [!NOTE]
> **Cryptographic Feasibility & The Law of Large Numbers:**
> The Bitcoin private keyspace is $2^{256}$ ($\approx 1.15 \times 10^{77}$ combinations). Even generating tens of thousands of keys per second across multiple machines, the probability of finding a collision with an existing address is astronomically close to zero. This project is created for educational and experimental purposes to explore cryptography, key derivation, and multiprocessing.

---

## ✨ Features

- **Portable OpenCL GPU Engine (Zero Extra Dependencies):** Runs 100% of the hot loop data-parallel on any OpenCL 1.2 GPU (**Apple Silicon, NVIDIA, AMD, Intel**) via Python's built-in `ctypes` loader (no `pyopencl` build headaches!). Combines **4×64-bit `secp256k1` field math**, **Montgomery's batch modular inversion**, **6-way GLV endomorphism + curve negation symmetry**, **register-only `SHA-256`/`RIPEMD-160`**, and a **two-stage GPU Bloom filter + 64-bit hash table** — delivering **190M+ keys/sec** and **380M+ addr/sec** on an Apple M4 Max GPU.
- **High-Performance CPU Fallback & Hybrid Mode:** Runs in **Hybrid mode (GPU + all CPU cores)** by default for maximum combined throughput (**387M+ addr/s** on M4 Max), or falls back seamlessly to Bitcoin Core's native `libsecp256k1` CFFI with curve-walking ($P + G$) and GLV-6x symmetry (**14M+ addr/sec** on 16 cores) on CPU-only machines. Use `--gpu` for quiet GPU-only mode or `--cpu` for CPU-only mode.
- **Rich Terminal Dashboard (TUI):** Real-time, sticky ANSI terminal interface featuring GPU device status & batch latency, visual CPU utilization bars, per-core load sparklines, RAM usage, live keys/sec and addr/sec throughput, cycle progress bar, and a live rolling activity ticker.
- **Dual Address Derivation:** Derives both **compressed and uncompressed** public key addresses per generated private key, doubling search coverage against early Bitcoin wallets (2009–2012 era).
- **Graceful Shutdown & Controls:** Press **`q`** or **`Ctrl+C`** at any point to stop GPU/CPU workers cleanly without tracebacks, restoring terminal state and displaying final metrics.
- **Fast Lookups:** Pre-compiled 20-byte `hash160` sets (CPU) and L1/L2-cache Bloom filter + 64-bit table (GPU) against 42,000+ dormant addresses.
- **Cryptographically Secure RNG:** Uses Python's `os.urandom(32)` to seed independent non-overlapping 256-bit regions.
- **Balance Verification & Instant Alerts:** Live balance queries on hits via `bitcoinlib`, local logging to `keys-found.txt`, and configurable SMTP TLS email alerts.
- **Continuous Execution:** Included shell and batch scripts (`run_forever.sh` / `run_forever.bat`) for 24/7 operation.

---

## 🖥️ Terminal Dashboard

When running `hunt.py`, the terminal provides a live, non-scrolling dashboard:

```text
╔════════════════════════════════════════════════════════════════════╗
║                     🪙  DORMANT BITCOIN HUNTER                     ║
╚════════════════════════════════════════════════════════════════════╝

  Status:  ● HUNTING     Engine: GPU + 16 CPU (OpenCL Hybrid GLV-6x)
  Targets: 42,425 addresses loaded      Matches: 0
  Cycle Progress: [████████████░░░░░░░░░░░░] 05:00 / 10:00 (50%)
  Controls: Press [q] or [Ctrl+C] to stop gracefully

  ┌─ SYSTEM UTILIZATION ──────────────────────────────────────────────┐
  │  GPU Device: Apple M4 Max (40 CUs, 260ms/batch) ● ACTIVE          │
  │  CPU Usage:  [████████████████████████]  99.2%                    │
  │  Per-Core:   [████████████████] (16 Cores)                        │
  │  RAM Usage:  [███████████░░░░░░░░░░░░░]  44.8% (56.4G / 128.0G)   │
  └───────────────────────────────────────────────────────────────────┘

  ┌─ SEARCH THROUGHPUT ───────────────────────────────────────────────┐
  │  Keys Rate:       193,634,902 keys/sec                            │
  │  Address Rate:    387,269,804 addr/sec (comp + uncomp)            │
  │  Total Keys:    58,090,470,600                                    │
  │  Total Addrs:  116,180,941,200                                    │
  └───────────────────────────────────────────────────────────────────┘

  ┌─ LIVE ACTIVITY SAMPLE ────────────────────────────────────────────┐
  │  Private Key:  ba67e0daa1...87e71700cc                            │
  │  Address (C):  1BLcP3j9Ug5Tf5NfuX1iQt6N6dygvBLCMq                 │
  │  Address (U):  1Kn8AeKFWQWYmqJ6xYyA3Q8bzQvnXwbVS5                 │
  └───────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### 1. Prerequisites
- **Python 3.8+** (tested up to Python 3.13)
- `pip`

### 2. Installation

Clone the repository and set up a virtual environment:

```bash
git clone https://github.com/mkhaled87/DormantBitcoinHunter.git
cd DormantBitcoinHunter

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Configuration

Copy the example configuration file:

```bash
cp env.example env.py
```

Edit `env.py` to match your preferences:
- `MAX_SECONDS`: Duration of each hunt cycle before reporting key generation rates.
- `NUM_INSTANCES`: Number of worker processes (`0` = auto-detect all CPU cores).
- `SEND_EMAILS`: Set to `True` if you want email alerts on a match (requires SMTP credentials).

### 4. Running the Hunter

**Default Mode (Hybrid OpenCL GPU + all CPU cores; auto-falls back to CPU if no GPU is found):**
```bash
python3 hunt.py
```

**CLI Mode Overrides (also forwarded by `./run_forever.sh` and `run_forever.bat`):**
```bash
python3 hunt.py --hybrid           # Run OpenCL GPU + all CPU cores together (default)
python3 hunt.py --gpu              # Force GPU-only mode (keeps CPU cool & idle)
python3 hunt.py --cpu              # Force multi-core CPU-only mode
python3 hunt.py --time 120         # Run a 120-second cycle (0 = continuous)
python3 hunt.py --cpu --workers 8  # Limit CPU mode to 8 worker processes
./run_forever.sh --gpu             # Continuous loop forwarding CLI flags
```

**Continuous Mode:**
- **Linux / macOS:**
  ```bash
  chmod +x run_forever.sh
  ./run_forever.sh
  ```
- **Windows:**
  ```cmd
  run_forever.bat
  ```

---

## ⚙️ Configuration Reference

All settings are configured inside `env.py`:

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `NUM_INSTANCES` | integer | `0` | Number of parallel CPU worker processes (`0` uses all detected CPU cores). |
| `MAX_SECONDS` | integer | `600` | Duration (in seconds) of each execution cycle (default: 10 min; `0` = continuous mode). |
| `USE_GPU` | boolean | `True` | Automatically accelerate hunting on any available OpenCL 1.2 GPU. |
| `USE_CPU_WITH_GPU` | boolean | `True` | Run multi-core CPU workers alongside the GPU in hybrid mode by default. |
| `GPU_DEVICE_INDEX` | integer | `0` | Index of the OpenCL GPU to use on multi-GPU systems. |
| `GPU_BATCH_STEPS` | integer | `64` | Curve-walk EC steps per GPU thread per batch (each step checks 12 addresses). |
| `GPU_THREADS` | integer | `0` | Parallel GPU work-items (`0` = auto-scaled to your GPU's compute units). |
| `OUT_FILE` | string | `"./keys-found.txt"` | File destination where matched private keys and balances are saved. |
| `SEND_EMAILS` | boolean | `True` | Whether to send an email alert when a match is found. |
| `SEND_TO` | list | `["email@email.com"]` | Recipient email address(es). |
| `SEND_FROM` | string | `"email@email.com"` | Sender email address. |
| `USER` | string | `"email@email.com"` | SMTP username. |
| `PASS` | string | `"password_goes_here"` | SMTP password or app password. |
| `SMTP_HOST` | string | `"my_smtp.host.com"` | SMTP relay server host. |
| `SMTP_PORT` | integer | `587` | SMTP port (typically `587` for STARTTLS). |

---

## 📊 How It Works

```mermaid
flowchart TD
    A["os.urandom(32)"] --> B["256-bit Private Key"]
    B --> C1["Compressed P2PKH Address"]
    B --> C2["Uncompressed P2PKH Address"]
    C1 --> D{"In Dormant Addresses List?"}
    C2 --> D
    D -- No --> E["Increment Counter & Loop"]
    E --> A
    D -- Yes --> F["Query Live Balance (bitcoinlib)"]
    F --> G["Append to keys-found.txt"]
    G --> H{"SEND_EMAILS enabled?"}
    H -- Yes --> I["Send SMTP Email Alert"]
    H -- No --> J["Continue Searching"]
    I --> J
```

---

## ☕ Donations

If you find this project interesting or educational, feel free to support:

- **BTC:** `1MKHALEDqXhBzqa86hj8FbDGW5HvDdA5Tq`
- **ETH:** `0x14551935EDf4aF06909336084412dd805aE14b26`

---

## ⚖️ Disclaimer

This software is provided for educational, research, and entertainment purposes only. The author accepts no responsibility for any misuse, damage, or loss resulting from running or modifying this software.
