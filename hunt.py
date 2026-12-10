#!/usr/bin/env python3

import os
import math
import time
import sys
import smtplib
import binascii
import multiprocessing
import ctypes
import ssl
import re
import signal
import hashlib
import threading
import argparse
from email.message import EmailMessage
from bitcoinlib.keys import HDKey
from bitcoinlib.services.services import Service

try:
    import gpu_opencl
    HAVE_GPU_MODULE = True
except ImportError:
    gpu_opencl = None
    HAVE_GPU_MODULE = False

try:
    import psutil
except ImportError:
    psutil = None

try:
    import coincurve
    HAVE_COINCURVE = True
    try:
        from coincurve._libsecp256k1 import ffi as _secp_ffi, lib as _secp_lib
        HAVE_LIBSECP_CFFI = True
    except ImportError:
        HAVE_LIBSECP_CFFI = False
except ImportError:
    HAVE_COINCURVE = False
    HAVE_LIBSECP_CFFI = False

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# secp256k1 GLV endomorphism cube roots of unity: beta^3 == 1 (mod p), lambda^3 == 1 (mod n)
GLV_BETA = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE
GLV_BETA2 = (GLV_BETA * GLV_BETA) % SECP256K1_P
GLV_LAMBDA = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
GLV_LAMBDA2 = (GLV_LAMBDA * GLV_LAMBDA) % SECP256K1_N

try:
    import termios
    import tty
    import select
    HAVE_TERMIOS = True
except ImportError:
    HAVE_TERMIOS = False

try:
    import msvcrt
    HAVE_MSVCRT = True
except ImportError:
    HAVE_MSVCRT = False

# import our configs
import addresses
try:
    import env
except ImportError:
    print("Error: 'env.py' configuration file not found.")
    print("Please copy 'env.example' to 'env.py' and adjust your settings:")
    print("  cp env.example env.py")
    sys.exit(1)

# ANSI terminal styles
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
WHITE = "\033[97m"

ANSI_REGEX = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
_B58_DIGITS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def visual_len(s):
    return len(ANSI_REGEX.sub('', s))


def pad_box_line(content, inner_width=65):
    vlen = visual_len(content)
    pad = max(0, inner_width - vlen)
    return f"  │  {content}{' ' * pad}│"


def make_bar(percent, bar_len=24, color=CYAN):
    p = max(0.0, min(100.0, percent))
    filled = int(round(bar_len * p / 100.0))
    empty = bar_len - filled
    return f"{color}{'█' * filled}{DIM}{'░' * empty}{RESET}"


def make_sparkline(per_cpu):
    if not per_cpu:
        return ""
    blocks = [" ", "▂", "▃", "▄", "▅", "▆", "▇", "█"]
    res = []
    for p in per_cpu:
        idx = min(7, int(p / 12.5))
        c = GREEN if p < 70 else (YELLOW if p < 85 else RED)
        res.append(f"{c}{blocks[idx]}{RESET}")
    return "".join(res)


def format_seconds(seconds):
    secs = int(max(0, seconds))
    m, s = divmod(secs, 60)
    h, m = divmod(m, 60)
    if h > 0:
        return f"{h:02d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def base58_check(payload):
    """Encodes bytes payload with 4-byte double SHA-256 checksum in Base58."""
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num = int.from_bytes(payload + checksum, 'big')
    res = []
    while num > 0:
        num, rem = divmod(num, 58)
        res.append(_B58_DIGITS[rem])
    for b in payload:
        if b == 0:
            res.append('1')
        else:
            break
    return ''.join(reversed(res))


def pub_to_b58(pub_bytes):
    """Converts raw secp256k1 public key bytes to Base58 legacy P2PKH address."""
    h160 = hashlib.new('ripemd160', hashlib.sha256(pub_bytes).digest()).digest()
    return base58_check(b'\x00' + h160)


def get_keypress():
    """Non-blocking keyboard check for quit keys ('q', 'x', etc.)"""
    if HAVE_MSVCRT:
        if msvcrt.kbhit():
            try:
                ch = msvcrt.getch().decode('utf-8', errors='ignore').lower()
                return ch
            except Exception:
                return None
    elif HAVE_TERMIOS or not sys.platform.startswith('win'):
        try:
            r, _, _ = select.select([sys.stdin], [], [], 0)
            if r:
                return sys.stdin.read(1).lower()
        except Exception:
            return None
    return None


# send email
def send_email(lucky_text):
    text = env.email_text + "\n" + lucky_text
    msg = EmailMessage()
    msg.set_content(text)
    msg['Subject'] = env.subject
    msg['From'] = env.SEND_FROM
    msg['To'] = env.SEND_TO
    context = ssl.create_default_context()
    s = smtplib.SMTP(env.SMTP_HOST, env.SMTP_PORT)
    s.starttls(context=context)
    s.login(env.USER, env.PASS)
    s.send_message(msg)
    s.quit()
    print('Lucky Email sent!')


def record_match(private_key_hex, address, key_type, match_count):
    """Triggered when an address collision is found."""
    with match_count.get_lock():
        match_count.value += 1

    try:
        balance = str((Service().getbalance(address)) / 1e8) + " BTC"
    except Exception:
        balance = "UNKNOWN"

    lucky_text = "--------------------------------------\n"
    lucky_text += f"FOUND A LUCKY PAIR ({key_type}):\n"
    lucky_text += f"PRIVATE KEY = {private_key_hex}\n"
    lucky_text += f"ADDRESS = {address}\n"
    lucky_text += f"BALANCE = {balance}\n"
    lucky_text += "--------------------------------------\n"

    if getattr(env, "SEND_EMAILS", False):
        try:
            send_email(lucky_text)
        except Exception as e:
            print("Sending email failed:", e)

    out_file = getattr(env, "OUT_FILE", "./keys-found.txt")
    try:
        with open(out_file, "a") as fl:
            fl.write(lucky_text)
    except Exception:
        pass


# worker process
def hunter(worker_idx, num_seconds, shared_counts, stop_event, sample_buf, match_count):
    # Ignore SIGINT in worker child processes so only the parent handles Ctrl+C cleanly
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    try:
        target_hashes = getattr(addresses, 'TARGET_HASHES', None)
        hash_to_address = getattr(addresses, 'HASH160_TO_ADDRESS', None)
        addresses_set = getattr(addresses, 'ADDRESSES_SET', None) or set(addresses.addresses)

        i = 0
        start = time.time()
        sha256 = hashlib.sha256
        urandom = os.urandom

        if HAVE_LIBSECP_CFFI and target_hashes is not None:
            # --- ULTRA-FAST CURVE-WALKING + 6-WAY GLV & NEGATION SYMMETRY ENGINE ---
            # Each EC point addition P + G yields 6 distinct private keys (12 addresses):
            #   (x, y) -> k,          (x, p-y) -> n - k
            #   (beta*x, y) -> lam*k, (beta*x, p-y) -> n - lam*k
            #   (beta^2*x, y) -> lam^2*k, (beta^2*x, p-y) -> n - lam^2*k
            ctx = coincurve.context.GLOBAL_CONTEXT.ctx
            p_a = _secp_ffi.new("secp256k1_pubkey *")
            p_b = _secp_ffi.new("secp256k1_pubkey *")
            g_struct = _secp_ffi.new("secp256k1_pubkey *")
            _secp_lib.secp256k1_ec_pubkey_create(ctx, g_struct, (1).to_bytes(32, "big"))
            arr_a = _secp_ffi.new("const secp256k1_pubkey *[]", [p_a, g_struct])
            arr_b = _secp_ffi.new("const secp256k1_pubkey *[]", [p_b, g_struct])
            step_pairs = ((p_b, arr_a), (p_a, arr_b))

            out_buf = _secp_ffi.new("unsigned char[65]")
            out_len = _secp_ffi.new("size_t *", 65)
            out_mv = memoryview(_secp_ffi.buffer(out_buf, 65))
            u_buf = bytearray(65)
            u_buf[0] = 4
            u_mv = memoryview(u_buf)
            c_buf = bytearray(33)
            c_mv = memoryview(c_buf)

            UNCOMPRESSED = _secp_lib.SECP256K1_EC_UNCOMPRESSED
            create_fn = _secp_lib.secp256k1_ec_pubkey_create
            combine_fn = _secp_lib.secp256k1_ec_pubkey_combine
            serialize_fn = _secp_lib.secp256k1_ec_pubkey_serialize
            ripemd_copy = hashlib.new("ripemd160").copy
            int_from_bytes = int.from_bytes
            P = SECP256K1_P
            N = SECP256K1_N
            BETA = GLV_BETA
            BETA2 = GLV_BETA2
            LAM = GLV_LAMBDA
            LAM2 = GLV_LAMBDA2

            STRIDE = 1024  # EC steps per stride (= 6,144 keys / 12,288 addresses)
            HALF_STRIDE = STRIDE // 2
            KEYS_PER_STRIDE = STRIDE * 6
            max_base = N - STRIDE - 2

            while not stop_event.is_set():
                k_base = (int_from_bytes(urandom(32), "big") % max_base) + 1
                if not create_fn(ctx, p_a, k_base.to_bytes(32, "big")):
                    continue

                cur_step = 0
                for _ in range(HALF_STRIDE):
                    for dst, arr in step_pairs:
                        cur_step += 1
                        combine_fn(ctx, dst, arr, 2)
                        out_len[0] = 65
                        serialize_fn(ctx, out_buf, out_len, dst, UNCOMPRESSED)

                        c_pos_prefix = 3 if (out_mv[64] & 1) else 2
                        c_neg_prefix = c_pos_prefix ^ 1
                        x_pos_mv = out_mv[1:33]
                        y_pos_mv = out_mv[33:65]
                        x_int = int_from_bytes(x_pos_mv, "big")
                        y_neg_bytes = (P - int_from_bytes(y_pos_mv, "big")).to_bytes(32, "big")

                        # --- Symmetry 1 & 2: P = (x, y) [k] and -P = (x, p-y) [n-k] ---
                        r = ripemd_copy(); r.update(sha256(out_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            pk_hex = (k_base + cur_step).to_bytes(32, "big").hex()
                            record_match(pk_hex, hash_to_address.get(h, pub_to_b58(bytes(out_mv))), "UNCOMPRESSED", match_count)

                        c_buf[0] = c_pos_prefix; c_buf[1:] = x_pos_mv
                        r = ripemd_copy(); r.update(sha256(c_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            pk_hex = (k_base + cur_step).to_bytes(32, "big").hex()
                            record_match(pk_hex, hash_to_address.get(h, pub_to_b58(bytes(c_mv))), "COMPRESSED", match_count)

                        c_buf[0] = c_neg_prefix
                        r = ripemd_copy(); r.update(sha256(c_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            pk_hex = (N - (k_base + cur_step)).to_bytes(32, "big").hex()
                            record_match(pk_hex, hash_to_address.get(h, pub_to_b58(bytes(c_mv))), "COMPRESSED", match_count)

                        u_buf[1:33] = x_pos_mv; u_buf[33:65] = y_neg_bytes
                        r = ripemd_copy(); r.update(sha256(u_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            pk_hex = (N - (k_base + cur_step)).to_bytes(32, "big").hex()
                            record_match(pk_hex, hash_to_address.get(h, pub_to_b58(bytes(u_mv))), "UNCOMPRESSED", match_count)

                        # --- Symmetry 3 & 4: (beta*x, y) [lam*k] and (beta*x, p-y) [n - lam*k] ---
                        x1_bytes = ((x_int * BETA) % P).to_bytes(32, "big")
                        c_buf[0] = c_pos_prefix; c_buf[1:] = x1_bytes
                        r = ripemd_copy(); r.update(sha256(c_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = ((k_base + cur_step) * LAM) % N
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(c_mv))), "COMPRESSED", match_count)

                        c_buf[0] = c_neg_prefix
                        r = ripemd_copy(); r.update(sha256(c_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = N - (((k_base + cur_step) * LAM) % N)
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(c_mv))), "COMPRESSED", match_count)

                        u_buf[1:33] = x1_bytes; u_buf[33:65] = y_pos_mv
                        r = ripemd_copy(); r.update(sha256(u_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = ((k_base + cur_step) * LAM) % N
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(u_mv))), "UNCOMPRESSED", match_count)

                        u_buf[33:65] = y_neg_bytes
                        r = ripemd_copy(); r.update(sha256(u_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = N - (((k_base + cur_step) * LAM) % N)
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(u_mv))), "UNCOMPRESSED", match_count)

                        # --- Symmetry 5 & 6: (beta^2*x, y) [lam^2*k] and (beta^2*x, p-y) [n - lam^2*k] ---
                        x2_bytes = ((x_int * BETA2) % P).to_bytes(32, "big")
                        c_buf[0] = c_pos_prefix; c_buf[1:] = x2_bytes
                        r = ripemd_copy(); r.update(sha256(c_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = ((k_base + cur_step) * LAM2) % N
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(c_mv))), "COMPRESSED", match_count)

                        c_buf[0] = c_neg_prefix
                        r = ripemd_copy(); r.update(sha256(c_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = N - (((k_base + cur_step) * LAM2) % N)
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(c_mv))), "COMPRESSED", match_count)

                        u_buf[1:33] = x2_bytes; u_buf[33:65] = y_pos_mv
                        r = ripemd_copy(); r.update(sha256(u_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = ((k_base + cur_step) * LAM2) % N
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(u_mv))), "UNCOMPRESSED", match_count)

                        u_buf[33:65] = y_neg_bytes
                        r = ripemd_copy(); r.update(sha256(u_mv).digest())
                        h = r.digest()
                        if h in target_hashes:
                            k_glv = N - (((k_base + cur_step) * LAM2) % N)
                            record_match(k_glv.to_bytes(32, "big").hex(), hash_to_address.get(h, pub_to_b58(bytes(u_mv))), "UNCOMPRESSED", match_count)

                i += KEYS_PER_STRIDE
                shared_counts[worker_idx] = i
                if worker_idx == 0:
                    last_pk_hex = (k_base + STRIDE).to_bytes(32, "big").hex()
                    last_c = (b"\x03" if (out_mv[64] & 1) else b"\x02") + bytes(out_mv[1:33])
                    sample_data = f"{last_pk_hex}|{pub_to_b58(last_c)}|{pub_to_b58(bytes(out_mv))}".encode("utf-8")[:255]
                    sample_buf.value = sample_data
                if num_seconds > 0 and (time.time() - start) >= num_seconds:
                    break
        elif HAVE_COINCURVE and target_hashes is not None:
            # --- HIGH-LEVEL COINCURVE CURVE-WALKING FALLBACK ---
            from_secret = coincurve.PublicKey.from_valid_secret
            combine_keys = coincurve.PublicKey.combine_keys
            g_pub = from_secret((1).to_bytes(32, "big"))
            ripemd_copy = hashlib.new("ripemd160").copy
            STRIDE = 2048
            max_base = SECP256K1_N - STRIDE - 2

            while not stop_event.is_set():
                k_base = (int.from_bytes(urandom(32), "big") % max_base) + 1
                try:
                    pub = from_secret(k_base.to_bytes(32, "big"))
                except Exception:
                    continue

                for offset in range(1, STRIDE + 1):
                    pub = combine_keys([pub, g_pub])
                    u_bytes = pub.format(compressed=False)
                    c_bytes = (b"\x03" if (u_bytes[64] & 1) else b"\x02") + u_bytes[1:33]

                    r_u = ripemd_copy(); r_u.update(sha256(u_bytes).digest())
                    h_u = r_u.digest()
                    r_c = ripemd_copy(); r_c.update(sha256(c_bytes).digest())
                    h_c = r_c.digest()

                    if h_c in target_hashes:
                        pk_hex = (k_base + offset).to_bytes(32, "big").hex()
                        matched_addr = hash_to_address.get(h_c, pub_to_b58(c_bytes))
                        record_match(pk_hex, matched_addr, "COMPRESSED", match_count)
                    elif h_u in target_hashes:
                        pk_hex = (k_base + offset).to_bytes(32, "big").hex()
                        matched_addr = hash_to_address.get(h_u, pub_to_b58(u_bytes))
                        record_match(pk_hex, matched_addr, "UNCOMPRESSED", match_count)

                i += STRIDE
                shared_counts[worker_idx] = i
                if worker_idx == 0:
                    last_pk_hex = (k_base + STRIDE).to_bytes(32, "big").hex()
                    sample_data = f"{last_pk_hex}|{pub_to_b58(c_bytes)}|{pub_to_b58(u_bytes)}".encode("utf-8")[:255]
                    sample_buf.value = sample_data
                if num_seconds > 0 and (time.time() - start) >= num_seconds:
                    break
        else:
            # --- COMPATIBILITY FALLBACK PATH (bitcoinlib HDKey) ---
            while not stop_event.is_set():
                private_key = binascii.hexlify(urandom(32)).decode('utf-8')
                key = HDKey(private_key)
                addr_compressed = key.address(encoding='base58')
                addr_uncompressed = key.address_uncompressed(encoding='base58')

                if addr_compressed in addresses_set:
                    record_match(private_key, addr_compressed, "COMPRESSED", match_count)
                elif addr_uncompressed in addresses_set:
                    record_match(private_key, addr_uncompressed, "UNCOMPRESSED", match_count)

                i += 1
                if i % 250 == 0:
                    shared_counts[worker_idx] = i
                    if worker_idx == 0:
                        sample_data = f"{private_key}|{addr_compressed}|{addr_uncompressed}".encode('utf-8')[:255]
                        sample_buf.value = sample_data
                    if num_seconds > 0 and (time.time() - start) >= num_seconds:
                        break

        shared_counts[worker_idx] = i
    except (KeyboardInterrupt, SystemExit):
        pass


def gpu_worker_loop(gpu_hunter, gpu_state, stop_event, sample_buf, match_count):
    """Runs persistent-state OpenCL GPU batches in a dedicated background thread."""
    hash_to_address = getattr(addresses, "HASH160_TO_ADDRESS", {})
    try:
        while not stop_event.is_set():
            t0 = time.perf_counter()
            hits = gpu_hunter.run_batch()
            batch_ms = (time.perf_counter() - t0) * 1000.0

            gpu_state["keys"] += gpu_hunter.keys_per_batch
            gpu_state["batch_ms"] = batch_ms
            gpu_state["batches"] += 1

            # Verify any GPU candidate hits (full 20-byte HASH160 check on CPU)
            for pk_hex, hash160_bytes, is_comp in hits:
                matched_addr = hash_to_address.get(hash160_bytes)
                if matched_addr is not None:
                    key_type = "COMPRESSED" if is_comp else "UNCOMPRESSED"
                    record_match(pk_hex, matched_addr, key_type, match_count)

            # Update live sample ticker once per batch (negligible cost on CPU)
            if HAVE_COINCURVE:
                try:
                    pk_hex = gpu_hunter.get_sample_key_hex()
                    pub = coincurve.PublicKey.from_valid_secret(bytes.fromhex(pk_hex))
                    c_addr = pub_to_b58(pub.format(compressed=True))
                    u_addr = pub_to_b58(pub.format(compressed=False))
                    sample_buf.value = f"{pk_hex}|{c_addr}|{u_addr}".encode("utf-8")[:255]
                except Exception:
                    pass
    except Exception as e:
        gpu_state["error"] = str(e)
    finally:
        gpu_state["active"] = False


def render_dashboard(elapsed, max_seconds, total_keys, key_rate, addr_rate, matches, sample_str, inst_count, is_final=False, stop_status=None, gpu_info=None):
    if psutil:
        cpu_pct = psutil.cpu_percent(interval=None)
        per_cpu = psutil.cpu_percent(interval=None, percpu=True)
        ram = psutil.virtual_memory()
        ram_pct = ram.percent
        ram_used = ram.used / (1024 ** 3)
        ram_total = ram.total / (1024 ** 3)
        ram_str = f"{ram_used:.1f}G / {ram_total:.1f}G"
    else:
        cpu_pct = 100.0 if not is_final else 0.0
        per_cpu = []
        ram_pct = 0.0
        ram_str = "N/A"

    cpu_color = GREEN if cpu_pct < 70 else (YELLOW if cpu_pct < 85 else RED)
    cpu_bar = make_bar(cpu_pct, 24, cpu_color)
    ram_bar = make_bar(ram_pct, 24, CYAN)
    spark = make_sparkline(per_cpu)

    if matches > 0:
        status_str = f"{BOLD}{RED}🚨 {matches} MATCH FOUND! 🚨{RESET}"
    elif is_final:
        if stop_status == "STOPPED":
            status_str = f"{BOLD}{YELLOW}⏹ STOPPED (User){RESET}"
        else:
            status_str = f"{BOLD}{CYAN}✔ COMPLETED{RESET}"
    else:
        status_str = f"{BOLD}{GREEN}● HUNTING{RESET}"

    if max_seconds > 0:
        time_pct = min(100.0, (elapsed / max_seconds) * 100.0)
        time_bar = make_bar(time_pct, 24, YELLOW)
        time_disp = f"[{time_bar}] {BOLD}{format_seconds(elapsed)} / {format_seconds(max_seconds)}{RESET} ({time_pct:.0f}%)"
    else:
        time_disp = f"{BOLD}{format_seconds(elapsed)}{RESET} (continuous mode)"

    sample_pk = "Initializing..."
    sample_c = "Searching..."
    sample_u = "Searching..."
    if sample_str and "|" in sample_str:
        parts = sample_str.split("|")
        sample_pk = parts[0]
        if len(sample_pk) > 24:
            sample_pk = f"{sample_pk[:10]}...{sample_pk[-10:]}"
        if len(parts) > 1:
            sample_c = parts[1]
        if len(parts) > 2:
            sample_u = parts[2]

    total_addrs = total_keys * 2
    num_targets = len(addresses.addresses)

    if gpu_info and inst_count > 0:
        workers_disp = f"GPU + {inst_count} CPU ({MAGENTA}OpenCL Hybrid GLV-6x{RESET})"
    elif gpu_info:
        workers_disp = f"{gpu_info['num_threads']:,} GPU threads ({MAGENTA}OpenCL GLV-6x{RESET})"
    else:
        if HAVE_LIBSECP_CFFI:
            engine_name = f"{CYAN}libsecp256k1 GLV-6x{RESET}"
        elif HAVE_COINCURVE:
            engine_name = f"{CYAN}coincurve curve-walk{RESET}"
        else:
            engine_name = f"{YELLOW}bitcoinlib (fallback){RESET}"
        workers_disp = f"{inst_count} processes ({engine_name})"

    output = []
    output.append(f"{BOLD}{CYAN}╔════════════════════════════════════════════════════════════════════╗{RESET}")
    output.append(f"{BOLD}{CYAN}║                     🪙  DORMANT BITCOIN HUNTER                     ║{RESET}")
    output.append(f"{BOLD}{CYAN}╚════════════════════════════════════════════════════════════════════╝{RESET}")
    output.append("")
    output.append(f"  {BOLD}Status:{RESET}  {status_str:<26} {BOLD}Engine:{RESET} {workers_disp}")
    output.append(f"  {BOLD}Targets:{RESET} {num_targets:,} addresses loaded      {BOLD}Matches:{RESET} {BOLD}{GREEN if matches == 0 else RED}{matches}{RESET}")
    output.append(f"  {BOLD}Cycle Progress:{RESET} {time_disp}")
    if not is_final:
        output.append(f"  {DIM}Controls: Press {BOLD}[q]{RESET}{DIM} or {BOLD}[Ctrl+C]{RESET}{DIM} to stop gracefully{RESET}")
    else:
        output.append("")
    output.append("")
    output.append(f"  {DIM}┌─ SYSTEM UTILIZATION ──────────────────────────────────────────────┐{RESET}")
    if gpu_info:
        gpu_badge = f"{GREEN}● ACTIVE{RESET}" if not is_final else f"{CYAN}✔ IDLE{RESET}"
        batch_ms = gpu_info.get("batch_ms", 0.0)
        batch_str = f"{batch_ms:.0f}ms/batch" if batch_ms > 0 else "warming up"
        gpu_name_short = gpu_info["name"][:22]
        output.append(pad_box_line(f"{BOLD}GPU Device:{RESET} {MAGENTA}{gpu_name_short}{RESET} ({gpu_info['compute_units']} CUs, {batch_str}) {gpu_badge}"))
    output.append(pad_box_line(f"{BOLD}CPU Usage:{RESET}  [{cpu_bar}] {BOLD}{cpu_pct:5.1f}%{RESET}"))
    if spark:
        core_count = len(per_cpu)
        output.append(pad_box_line(f"{BOLD}Per-Core:{RESET}   [{spark}] {BOLD}({core_count} Cores){RESET}"))
    output.append(pad_box_line(f"{BOLD}RAM Usage:{RESET}  [{ram_bar}] {BOLD}{ram_pct:5.1f}%{RESET} ({ram_str})"))
    output.append(f"  {DIM}└───────────────────────────────────────────────────────────────────┘{RESET}")
    output.append("")
    output.append(f"  {DIM}┌─ SEARCH THROUGHPUT ───────────────────────────────────────────────┐{RESET}")
    output.append(pad_box_line(f"{BOLD}Keys Rate:{RESET}     {CYAN}{math.floor(key_rate):>13,}{RESET} keys/sec"))
    output.append(pad_box_line(f"{BOLD}Address Rate:{RESET}  {GREEN}{math.floor(addr_rate):>13,}{RESET} addr/sec (comp + uncomp)"))
    output.append(pad_box_line(f"{BOLD}Total Keys:{RESET}    {total_keys:>13,}"))
    output.append(pad_box_line(f"{BOLD}Total Addrs:{RESET}   {total_addrs:>13,}"))
    output.append(f"  {DIM}└───────────────────────────────────────────────────────────────────┘{RESET}")
    output.append("")
    output.append(f"  {DIM}┌─ LIVE ACTIVITY SAMPLE ────────────────────────────────────────────┐{RESET}")
    output.append(pad_box_line(f"{BOLD}Private Key:{RESET}  {DIM}{sample_pk}{RESET}"))
    output.append(pad_box_line(f"{BOLD}Address (C):{RESET}  {sample_c}"))
    output.append(pad_box_line(f"{BOLD}Address (U):{RESET}  {sample_u}"))
    output.append(f"  {DIM}└───────────────────────────────────────────────────────────────────┘{RESET}")

    return "\n".join(output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Dormant Bitcoin Hunter (OpenCL GPU + Multi-Core CPU)")
    parser.add_argument("--cpu", action="store_true", help="Force CPU-only mode (disable OpenCL GPU)")
    parser.add_argument("--gpu", action="store_true", help="Force GPU-only mode (disable CPU workers)")
    parser.add_argument("--hybrid", action="store_true", help="Run OpenCL GPU and all CPU cores simultaneously (default)")
    parser.add_argument("--time", type=int, default=None, help="Override MAX_SECONDS from env.py (0 = continuous)")
    parser.add_argument("--workers", type=int, default=None, help="Override NUM_INSTANCES CPU workers from env.py")
    args = parser.parse_args()

    max_seconds = getattr(env, "MAX_SECONDS", 600) if args.time is None else args.time
    use_gpu = getattr(env, "USE_GPU", True)
    use_cpu_with_gpu = getattr(env, "USE_CPU_WITH_GPU", True)

    if args.cpu:
        use_gpu = False
    elif args.hybrid:
        use_gpu = True
        use_cpu_with_gpu = True
    elif args.gpu:
        use_gpu = True
        use_cpu_with_gpu = False

    # Attempt OpenCL GPU initialization if requested
    gpu_hunter = None
    gpu_info = None
    gpu_state = {"keys": 0, "batch_ms": 0.0, "batches": 0, "active": False, "error": None}
    gpu_thread = None

    if use_gpu and HAVE_GPU_MODULE and HAVE_COINCURVE and getattr(addresses, "TARGET_HASHES", None):
        try:
            gpu_devices = gpu_opencl.detect_gpu_devices()
            if gpu_devices:
                gpu_dev_idx = getattr(env, "GPU_DEVICE_INDEX", 0)
                gpu_batch_steps = getattr(env, "GPU_BATCH_STEPS", 64)
                gpu_threads = getattr(env, "GPU_THREADS", 0)
                gpu_hunter = gpu_opencl.OpenCLHunter(
                    addresses.TARGET_HASHES,
                    device_index=gpu_dev_idx,
                    num_threads=gpu_threads if gpu_threads > 0 else None,
                    batch_steps=gpu_batch_steps,
                )
                gpu_info = {
                    "name": gpu_hunter.device_name,
                    "compute_units": gpu_hunter.compute_units,
                    "num_threads": gpu_hunter.num_threads,
                    "batch_ms": 0.0,
                }
        except Exception as e:
            if args.gpu:
                print(f"Warning: OpenCL GPU initialization failed ({e}); falling back to CPU.")
            gpu_hunter = None
            gpu_info = None

    # Determine CPU worker count
    if gpu_hunter is not None and not use_cpu_with_gpu:
        inst_count = 0
    else:
        cfg_workers = env.NUM_INSTANCES if args.workers is None else args.workers
        inst_count = multiprocessing.cpu_count() if cfg_workers == 0 else cfg_workers

    shared_counts = multiprocessing.RawArray(ctypes.c_uint64, max(1, inst_count))
    sample_buf = multiprocessing.Array(ctypes.c_char, 256)
    match_count = multiprocessing.Value('i', 0)
    stop_event = multiprocessing.Event()

    # Start CPU workers (if CPU or Hybrid mode)
    processes = []
    for i in range(inst_count):
        p = multiprocessing.Process(
            target=hunter,
            args=(i, max_seconds, shared_counts, stop_event, sample_buf, match_count)
        )
        processes.append(p)
        p.start()

    # Start OpenCL GPU worker thread (if GPU or Hybrid mode)
    if gpu_hunter is not None:
        gpu_state["active"] = True
        gpu_thread = threading.Thread(
            target=gpu_worker_loop,
            args=(gpu_hunter, gpu_state, stop_event, sample_buf, match_count),
            daemon=True,
        )
        gpu_thread.start()

    is_tty = sys.stdout.isatty()
    old_term_settings = None

    if is_tty:
        # Hide cursor & clear screen
        sys.stdout.write("\033[2J\033[H\033[?25l")
        sys.stdout.flush()

        # Set terminal to cbreak mode so single keystrokes like 'q' can be read immediately
        if HAVE_TERMIOS and sys.stdin.isatty():
            try:
                old_term_settings = termios.tcgetattr(sys.stdin)
                tty.setcbreak(sys.stdin.fileno())
            except Exception:
                old_term_settings = None

    start_time = time.time()
    last_log_time = start_time
    interrupted_by_user = False

    try:
        while True:
            time.sleep(0.12)
            elapsed = time.time() - start_time
            cpu_keys = sum(shared_counts) if inst_count > 0 else 0
            total_keys = cpu_keys + gpu_state["keys"]
            key_rate = total_keys / elapsed if elapsed > 0 else 0
            addr_rate = (total_keys * 2) / elapsed if elapsed > 0 else 0
            matches = match_count.value

            if gpu_info is not None:
                gpu_info["batch_ms"] = gpu_state["batch_ms"]

            # Check for keyboard shortcut to stop
            key = get_keypress()
            if key in ('q', 'x', '\x03'):
                interrupted_by_user = True
                break

            try:
                sample_str = sample_buf.value.decode('utf-8')
            except Exception:
                sample_str = ""

            if is_tty:
                dashboard = render_dashboard(
                    elapsed, max_seconds, total_keys, key_rate, addr_rate,
                    matches, sample_str, inst_count, is_final=False, gpu_info=gpu_info
                )
                sys.stdout.write("\033[H" + dashboard + "\n")
                sys.stdout.flush()
            else:
                if elapsed - last_log_time >= 10.0:
                    last_log_time = elapsed
                    cpu_str = f"CPU: {psutil.cpu_percent(interval=None):.1f}%" if psutil else ""
                    print(f"[{format_seconds(elapsed)}] {total_keys:,} keys ({total_keys*2:,} addr) | {math.floor(key_rate):,} keys/s | {cpu_str}")

            # Check if cycle time is reached
            if max_seconds > 0 and elapsed >= max_seconds:
                break

            # If all workers terminated early
            cpu_alive = any(p.is_alive() for p in processes)
            gpu_alive = gpu_thread is not None and gpu_thread.is_alive()
            if not cpu_alive and not gpu_alive:
                break

    except KeyboardInterrupt:
        interrupted_by_user = True
    finally:
        # Signal all workers to stop immediately
        stop_event.set()

        # Restore terminal settings immediately
        if old_term_settings is not None:
            try:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_term_settings)
            except Exception:
                pass

        # Join GPU thread cleanly
        if gpu_thread is not None:
            gpu_thread.join(timeout=2.0)

        # Join CPU worker processes cleanly
        for p in processes:
            p.join(timeout=0.5)
            if p.is_alive():
                p.terminate()

        if gpu_hunter is not None:
            gpu_hunter.close()

        elapsed = time.time() - start_time
        cpu_keys = sum(shared_counts) if inst_count > 0 else 0
        total_keys = cpu_keys + gpu_state["keys"]
        key_rate = total_keys / elapsed if elapsed > 0 else 0
        addr_rate = (total_keys * 2) / elapsed if elapsed > 0 else 0
        matches = match_count.value

        if gpu_info is not None:
            gpu_info["batch_ms"] = gpu_state["batch_ms"]

        try:
            sample_str = sample_buf.value.decode('utf-8')
        except Exception:
            sample_str = ""

        if is_tty:
            sys.stdout.write("\033[?25h")  # restore cursor
            final_status = "STOPPED" if interrupted_by_user else "COMPLETED"
            dashboard = render_dashboard(
                elapsed, max_seconds, total_keys, key_rate, addr_rate,
                matches, sample_str, inst_count, is_final=True, stop_status=final_status, gpu_info=gpu_info
            )
            sys.stdout.write("\033[H" + dashboard + "\n\n")
            sys.stdout.flush()
        else:
            reason = "Stopped by user" if interrupted_by_user else "Completed"
            print(f"\n{reason}: {total_keys:,} keys ({total_keys*2:,} addr) in {format_seconds(elapsed)} ({math.floor(key_rate):,} keys/s, {math.floor(addr_rate):,} addr/s). Matches: {matches}")

        if interrupted_by_user:
            sys.exit(130)
