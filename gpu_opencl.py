#!/usr/bin/env python3
"""
Zero-dependency portable OpenCL 1.2 GPU backend for Dormant Bitcoin Hunter.

Loads the OS OpenCL runtime directly via ctypes (no pyopencl compilation needed):
  - macOS:   /System/Library/Frameworks/OpenCL.framework/OpenCL
  - Linux:   libOpenCL.so.1 / libOpenCL.so
  - Windows: OpenCL.dll
"""

import ctypes
import os
import struct
import sys
import hashlib

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GLV_LAMBDA = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
GLV_LAMBDA2 = (GLV_LAMBDA * GLV_LAMBDA) % SECP256K1_N

# OpenCL 1.2 constants
CL_SUCCESS = 0
CL_DEVICE_TYPE_GPU = 1 << 2
CL_DEVICE_TYPE_ALL = 0xFFFFFFFF

CL_DEVICE_NAME = 0x102B
CL_DEVICE_VENDOR = 0x102C
CL_DEVICE_MAX_COMPUTE_UNITS = 0x1002
CL_DEVICE_MAX_WORK_GROUP_SIZE = 0x1004
CL_DEVICE_GLOBAL_MEM_SIZE = 0x101F

CL_PROGRAM_BUILD_LOG = 0x1183

CL_MEM_READ_WRITE = 1 << 0
CL_MEM_WRITE_ONLY = 1 << 1
CL_MEM_READ_ONLY = 1 << 2
CL_MEM_COPY_HOST_PTR = 1 << 5

BLOOM_BITS = 1 << 20           # 1,048,576 bits = 128 KB
BLOOM_BITS_MASK = BLOOM_BITS - 1
TABLE_SIZE = 1 << 17           # 131,072 uint64 entries = 1 MB
TABLE_MASK = TABLE_SIZE - 1
MAX_HITS = 64

# struct hit_t { uint tid, step, sym_id, is_compressed, hash160[5]; } -> 9 * uint32 = 36 bytes
HIT_STRUCT = struct.Struct("<IIII5I")


def _load_opencl_lib():
    """Attempts to load the platform's OpenCL shared library via ctypes."""
    candidates = []
    if sys.platform == "darwin":
        candidates.append("/System/Library/Frameworks/OpenCL.framework/OpenCL")
    elif sys.platform.startswith("win"):
        candidates.append("OpenCL.dll")
    else:
        candidates.extend(["libOpenCL.so.1", "libOpenCL.so"])

    for path in candidates:
        try:
            lib = ctypes.CDLL(path)
            _configure_cl_signatures(lib)
            return lib
        except OSError:
            continue
    return None


def _configure_cl_signatures(lib):
    """Configures ctypes argtypes/restypes for OpenCL 1.2 functions we use."""
    c_int = ctypes.c_int
    c_uint = ctypes.c_uint
    c_size_t = ctypes.c_size_t
    c_void_p = ctypes.c_void_p
    c_char_p = ctypes.c_char_p

    lib.clGetPlatformIDs.argtypes = [c_uint, ctypes.POINTER(c_void_p), ctypes.POINTER(c_uint)]
    lib.clGetPlatformIDs.restype = c_int

    lib.clGetDeviceIDs.argtypes = [c_void_p, ctypes.c_uint64, c_uint, ctypes.POINTER(c_void_p), ctypes.POINTER(c_uint)]
    lib.clGetDeviceIDs.restype = c_int

    lib.clGetDeviceInfo.argtypes = [c_void_p, c_uint, c_size_t, c_void_p, ctypes.POINTER(c_size_t)]
    lib.clGetDeviceInfo.restype = c_int

    lib.clCreateContext.argtypes = [c_void_p, c_uint, ctypes.POINTER(c_void_p), c_void_p, c_void_p, ctypes.POINTER(c_int)]
    lib.clCreateContext.restype = c_void_p

    lib.clCreateCommandQueue.argtypes = [c_void_p, c_void_p, ctypes.c_uint64, ctypes.POINTER(c_int)]
    lib.clCreateCommandQueue.restype = c_void_p

    lib.clCreateProgramWithSource.argtypes = [c_void_p, c_uint, ctypes.POINTER(c_char_p), ctypes.POINTER(c_size_t), ctypes.POINTER(c_int)]
    lib.clCreateProgramWithSource.restype = c_void_p

    lib.clBuildProgram.argtypes = [c_void_p, c_uint, ctypes.POINTER(c_void_p), c_char_p, c_void_p, c_void_p]
    lib.clBuildProgram.restype = c_int

    lib.clGetProgramBuildInfo.argtypes = [c_void_p, c_void_p, c_uint, c_size_t, c_void_p, ctypes.POINTER(c_size_t)]
    lib.clGetProgramBuildInfo.restype = c_int

    lib.clCreateKernel.argtypes = [c_void_p, c_char_p, ctypes.POINTER(c_int)]
    lib.clCreateKernel.restype = c_void_p

    lib.clCreateBuffer.argtypes = [c_void_p, ctypes.c_uint64, c_size_t, c_void_p, ctypes.POINTER(c_int)]
    lib.clCreateBuffer.restype = c_void_p

    lib.clSetKernelArg.argtypes = [c_void_p, c_uint, c_size_t, c_void_p]
    lib.clSetKernelArg.restype = c_int

    lib.clEnqueueNDRangeKernel.argtypes = [
        c_void_p, c_void_p, c_uint,
        ctypes.POINTER(c_size_t), ctypes.POINTER(c_size_t), ctypes.POINTER(c_size_t),
        c_uint, c_void_p, c_void_p
    ]
    lib.clEnqueueNDRangeKernel.restype = c_int

    lib.clEnqueueReadBuffer.argtypes = [
        c_void_p, c_void_p, c_uint, c_size_t, c_size_t, c_void_p,
        c_uint, c_void_p, c_void_p
    ]
    lib.clEnqueueReadBuffer.restype = c_int

    lib.clEnqueueWriteBuffer.argtypes = [
        c_void_p, c_void_p, c_uint, c_size_t, c_size_t, c_void_p,
        c_uint, c_void_p, c_void_p
    ]
    lib.clEnqueueWriteBuffer.restype = c_int

    lib.clFinish.argtypes = [c_void_p]
    lib.clFinish.restype = c_int

    lib.clReleaseMemObject.argtypes = [c_void_p]
    lib.clReleaseMemObject.restype = c_int
    lib.clReleaseKernel.argtypes = [c_void_p]
    lib.clReleaseKernel.restype = c_int
    lib.clReleaseProgram.argtypes = [c_void_p]
    lib.clReleaseProgram.restype = c_int
    lib.clReleaseCommandQueue.argtypes = [c_void_p]
    lib.clReleaseCommandQueue.restype = c_int
    lib.clReleaseContext.argtypes = [c_void_p]
    lib.clReleaseContext.restype = c_int


def _fe_to_le_bytes(val):
    """Encodes a 256-bit integer as 4 little-endian uint64 limbs (32 bytes)."""
    return val.to_bytes(32, "little")


def _le_bytes_to_int(b):
    return int.from_bytes(b, "little")


def _build_lookup_tables(target_hashes):
    """
    Builds the two-stage GPU lookup structures from 20-byte HASH160 targets:
      1. 128 KB Bloom filter bitset (BLOOM_BITS bits, 3 probes)
      2. 1 MB open-addressed 64-bit prefix hash table (TABLE_SIZE ulongs)
    """
    bloom_words = bytearray(BLOOM_BITS // 8)
    bloom_arr = (ctypes.c_uint32 * (BLOOM_BITS // 32)).from_buffer(bloom_words)
    table_arr = (ctypes.c_uint64 * TABLE_SIZE)()

    for h in target_hashes:
        key = int.from_bytes(h[:8], "little")
        if key == 0:
            continue

        # Bloom filter bits
        b0 = key & BLOOM_BITS_MASK
        b1 = (key >> 20) & BLOOM_BITS_MASK
        b2 = (key >> 40) & BLOOM_BITS_MASK
        bloom_arr[b0 >> 5] |= (1 << (b0 & 31))
        bloom_arr[b1 >> 5] |= (1 << (b1 & 31))
        bloom_arr[b2 >> 5] |= (1 << (b2 & 31))

        # Open-addressed hash table
        idx = (key ^ (key >> 32)) & TABLE_MASK
        while True:
            cur = table_arr[idx]
            if cur == 0 or cur == key:
                table_arr[idx] = key
                break
            idx = (idx + 1) & TABLE_MASK

    return bloom_arr, table_arr


def _generate_g_table(batch_steps):
    """Computes affine (x, y) of 1*G .. batch_steps*G as little-endian 4x64-bit buffers."""
    import coincurve
    gx_buf = bytearray(batch_steps * 32)
    gy_buf = bytearray(batch_steps * 32)

    g_pub = coincurve.PublicKey.from_valid_secret((1).to_bytes(32, "big"))
    cur = g_pub
    for j in range(batch_steps):
        u = cur.format(compressed=False)
        x = int.from_bytes(u[1:33], "big")
        y = int.from_bytes(u[33:65], "big")
        gx_buf[j * 32:(j + 1) * 32] = _fe_to_le_bytes(x)
        gy_buf[j * 32:(j + 1) * 32] = _fe_to_le_bytes(y)
        if j + 1 < batch_steps:
            cur = coincurve.PublicKey.combine_keys([cur, g_pub])

    return gx_buf, gy_buf


def _generate_initial_states(num_threads, custom_k_list=None):
    """
    Fast initialization of num_threads independent (k_init, x, y) states.
    Uses 64 random 256-bit seeds stepped by a huge non-overlapping gap (2^48)
    via libsecp256k1 CFFI (~120 ms for 65,536 threads).
    """
    import coincurve
    from coincurve._libsecp256k1 import ffi, lib

    ctx = coincurve.context.GLOBAL_CONTEXT.ctx
    sx_buf = bytearray(num_threads * 32)
    sy_buf = bytearray(num_threads * 32)
    k_inits = [0] * num_threads

    out_buf = ffi.new("unsigned char[65]")
    out_len = ffi.new("size_t *", 65)
    out_mv = memoryview(ffi.buffer(out_buf, 65))
    UNCOMPRESSED = lib.SECP256K1_EC_UNCOMPRESSED

    if custom_k_list is not None:
        p = ffi.new("secp256k1_pubkey *")
        for tid in range(num_threads):
            k = custom_k_list[tid]
            k_inits[tid] = k
            lib.secp256k1_ec_pubkey_create(ctx, p, k.to_bytes(32, "big"))
            out_len[0] = 65
            lib.secp256k1_ec_pubkey_serialize(ctx, out_buf, out_len, p, UNCOMPRESSED)
            x = int.from_bytes(out_mv[1:33], "big")
            y = int.from_bytes(out_mv[33:65], "big")
            sx_buf[tid * 32:(tid + 1) * 32] = _fe_to_le_bytes(x)
            sy_buf[tid * 32:(tid + 1) * 32] = _fe_to_le_bytes(y)
        return k_inits, sx_buf, sy_buf

    # Separate adjacent threads by 2^48 keys (~281 trillion) so they never overlap
    GAP = 1 << 48
    p_a = ffi.new("secp256k1_pubkey *")
    p_b = ffi.new("secp256k1_pubkey *")
    gap_p = ffi.new("secp256k1_pubkey *")
    lib.secp256k1_ec_pubkey_create(ctx, gap_p, GAP.to_bytes(32, "big"))
    arr_a = ffi.new("const secp256k1_pubkey *[]", [p_a, gap_p])
    arr_b = ffi.new("const secp256k1_pubkey *[]", [p_b, gap_p])

    group_size = 1024
    max_seed = SECP256K1_N - (GAP * (group_size + 2)) - (1 << 40)

    tid = 0
    while tid < num_threads:
        k_cur = (int.from_bytes(os.urandom(32), "big") % max_seed) + (1 << 20)
        lib.secp256k1_ec_pubkey_create(ctx, p_a, k_cur.to_bytes(32, "big"))
        cur_p = p_a
        use_a = True
        count = min(group_size, num_threads - tid)

        for _ in range(count):
            k_inits[tid] = k_cur
            out_len[0] = 65
            lib.secp256k1_ec_pubkey_serialize(ctx, out_buf, out_len, cur_p, UNCOMPRESSED)
            x = int.from_bytes(out_mv[1:33], "big")
            y = int.from_bytes(out_mv[33:65], "big")
            sx_buf[tid * 32:(tid + 1) * 32] = _fe_to_le_bytes(x)
            sy_buf[tid * 32:(tid + 1) * 32] = _fe_to_le_bytes(y)
            tid += 1

            k_cur += GAP
            if use_a:
                lib.secp256k1_ec_pubkey_combine(ctx, p_b, arr_a, 2)
                cur_p = p_b
            else:
                lib.secp256k1_ec_pubkey_combine(ctx, p_a, arr_b, 2)
                cur_p = p_a
            use_a = not use_a

    return k_inits, sx_buf, sy_buf


def reconstruct_private_key(k_base, sym_id):
    """Maps (k, sym_id) -> exact 256-bit private key scalar for all 6 GLV+Negation symmetries."""
    if sym_id == 0:
        return k_base
    elif sym_id == 1:
        return SECP256K1_N - k_base
    elif sym_id == 2:
        return (k_base * GLV_LAMBDA) % SECP256K1_N
    elif sym_id == 3:
        return SECP256K1_N - ((k_base * GLV_LAMBDA) % SECP256K1_N)
    elif sym_id == 4:
        return (k_base * GLV_LAMBDA2) % SECP256K1_N
    elif sym_id == 5:
        return SECP256K1_N - ((k_base * GLV_LAMBDA2) % SECP256K1_N)
    raise ValueError(f"Unknown sym_id: {sym_id}")


def detect_gpu_devices():
    """Returns a list of available OpenCL GPU devices: [(platform, device, name, compute_units, global_mem_gb)]."""
    lib = _load_opencl_lib()
    if lib is None:
        return []

    num_platforms = ctypes.c_uint(0)
    if lib.clGetPlatformIDs(0, None, ctypes.byref(num_platforms)) != CL_SUCCESS or num_platforms.value == 0:
        return []

    pids = (ctypes.c_void_p * num_platforms.value)()
    lib.clGetPlatformIDs(num_platforms.value, pids, None)

    devices = []
    for p in pids:
        num_devs = ctypes.c_uint(0)
        if lib.clGetDeviceIDs(p, CL_DEVICE_TYPE_GPU, 0, None, ctypes.byref(num_devs)) != CL_SUCCESS or num_devs.value == 0:
            continue
        dids = (ctypes.c_void_p * num_devs.value)()
        lib.clGetDeviceIDs(p, CL_DEVICE_TYPE_GPU, num_devs.value, dids, None)
        for d in dids:
            name_buf = ctypes.create_string_buffer(256)
            cu = ctypes.c_uint(0)
            gmem = ctypes.c_uint64(0)
            lib.clGetDeviceInfo(d, CL_DEVICE_NAME, 256, name_buf, None)
            lib.clGetDeviceInfo(d, CL_DEVICE_MAX_COMPUTE_UNITS, 4, ctypes.byref(cu), None)
            lib.clGetDeviceInfo(d, CL_DEVICE_GLOBAL_MEM_SIZE, 8, ctypes.byref(gmem), None)
            devices.append({
                "platform": p,
                "device": d,
                "name": name_buf.value.decode("utf-8", errors="replace").strip(),
                "compute_units": cu.value,
                "global_mem_gb": gmem.value / (1024 ** 3),
            })
    return devices


class OpenCLHunter:
    """Persistent-state data-parallel OpenCL GPU hunter."""

    def __init__(self, target_hashes, device_index=0, num_threads=None, batch_steps=64, custom_k_list=None):
        self.lib = _load_opencl_lib()
        if self.lib is None:
            raise RuntimeError("OpenCL runtime library not found on this system.")

        devices = detect_gpu_devices()
        if not devices:
            raise RuntimeError("No OpenCL GPU devices detected.")

        dev_info = devices[min(device_index, len(devices) - 1)]
        self.device_name = dev_info["name"]
        self.compute_units = dev_info["compute_units"]
        self.global_mem_gb = dev_info["global_mem_gb"]
        self.device_id = ctypes.c_void_p(dev_info["device"])

        self.batch_steps = batch_steps
        if custom_k_list is not None:
            self.num_threads = len(custom_k_list)
        elif num_threads is not None and num_threads > 0:
            self.num_threads = ((num_threads + 255) // 256) * 256
        else:
            # Scale work-items to GPU compute units (e.g. 40 CUs -> 131,072 threads)
            self.num_threads = max(16384, min(131072, self.compute_units * 3276))
            self.num_threads = ((self.num_threads + 255) // 256) * 256

        self.keys_per_batch = self.num_threads * self.batch_steps * 6
        self.addrs_per_batch = self.keys_per_batch * 2
        self.batches_completed = 0

        # Create context & command queue
        err = ctypes.c_int(0)
        self.context = self.lib.clCreateContext(None, 1, ctypes.byref(self.device_id), None, None, ctypes.byref(err))
        if err.value != CL_SUCCESS or not self.context:
            raise RuntimeError(f"clCreateContext failed: {err.value}")

        self.queue = self.lib.clCreateCommandQueue(self.context, self.device_id, 0, ctypes.byref(err))
        if err.value != CL_SUCCESS or not self.queue:
            raise RuntimeError(f"clCreateCommandQueue failed: {err.value}")

        # Load and compile kernel
        kernel_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secp256k1_kernel.cl")
        with open(kernel_path, "rb") as f:
            src_bytes = f.read()

        src_ptr = ctypes.c_char_p(src_bytes)
        src_len = ctypes.c_size_t(len(src_bytes))
        self.program = self.lib.clCreateProgramWithSource(
            self.context, 1, ctypes.byref(src_ptr), ctypes.byref(src_len), ctypes.byref(err)
        )
        if err.value != CL_SUCCESS:
            raise RuntimeError(f"clCreateProgramWithSource failed: {err.value}")

        build_opts = (
            f"-DBATCH_STEPS={self.batch_steps} "
            f"-DBLOOM_BITS_MASK=0x{BLOOM_BITS_MASK:X}U "
            f"-DTABLE_MASK=0x{TABLE_MASK:X}U"
        ).encode("utf-8")

        build_err = self.lib.clBuildProgram(self.program, 1, ctypes.byref(self.device_id), build_opts, None, None)
        if build_err != CL_SUCCESS:
            log_size = ctypes.c_size_t(0)
            self.lib.clGetProgramBuildInfo(self.program, self.device_id, CL_PROGRAM_BUILD_LOG, 0, None, ctypes.byref(log_size))
            log_buf = ctypes.create_string_buffer(max(1, log_size.value))
            self.lib.clGetProgramBuildInfo(self.program, self.device_id, CL_PROGRAM_BUILD_LOG, log_size.value, log_buf, None)
            raise RuntimeError(f"OpenCL build failed ({build_err}):\n{log_buf.value.decode('utf-8', errors='replace')}")

        self.kernel = self.lib.clCreateKernel(self.program, b"hunt_batch", ctypes.byref(err))
        if err.value != CL_SUCCESS:
            raise RuntimeError(f"clCreateKernel failed: {err.value}")

        # Prepare host data & upload once to GPU VRAM
        bloom_arr, table_arr = _build_lookup_tables(target_hashes)
        gx_buf, gy_buf = _generate_g_table(self.batch_steps)
        self.k_inits, sx_buf, sy_buf = _generate_initial_states(self.num_threads, custom_k_list=custom_k_list)

        self._buffers = []
        self.buf_state_x = self._create_buffer(CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, sx_buf)
        self.buf_state_y = self._create_buffer(CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, sy_buf)
        self.buf_gx = self._create_buffer(CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, gx_buf)
        self.buf_gy = self._create_buffer(CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, gy_buf)
        self.buf_bloom = self._create_buffer(CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, bloom_arr)
        self.buf_table = self._create_buffer(CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, table_arr)

        self._hits_host = bytearray(MAX_HITS * HIT_STRUCT.size)
        self._zero_uint = ctypes.c_uint32(0)
        self._hit_count_host = ctypes.c_uint32(0)
        self.buf_hits = self._create_buffer(CL_MEM_WRITE_ONLY, size=len(self._hits_host))
        self.buf_hit_count = self._create_buffer(CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, self._zero_uint)

        # Bind static kernel arguments once
        self._set_arg(0, ctypes.c_void_p(self.buf_state_x))
        self._set_arg(1, ctypes.c_void_p(self.buf_state_y))
        self._set_arg(2, ctypes.c_void_p(self.buf_gx))
        self._set_arg(3, ctypes.c_void_p(self.buf_gy))
        self._set_arg(4, ctypes.c_void_p(self.buf_bloom))
        self._set_arg(5, ctypes.c_void_p(self.buf_table))
        self._set_arg(6, ctypes.c_void_p(self.buf_hits))
        self._set_arg(7, ctypes.c_void_p(self.buf_hit_count))
        self._set_arg(8, ctypes.c_uint32(self.num_threads))

        # Workgroup size
        local_sz = min(256, self.num_threads)
        while self.num_threads % local_sz != 0 and local_sz > 1:
            local_sz //= 2
        self._global_size = ctypes.c_size_t(self.num_threads)
        self._local_size = ctypes.c_size_t(local_sz)

    def _create_buffer(self, flags, host_obj=None, size=None):
        err = ctypes.c_int(0)
        if host_obj is not None:
            if isinstance(host_obj, (bytes, bytearray)):
                c_arr = (ctypes.c_char * len(host_obj)).from_buffer(host_obj)
                ptr = ctypes.cast(c_arr, ctypes.c_void_p)
                sz = len(host_obj)
            else:
                ptr = ctypes.byref(host_obj)
                sz = ctypes.sizeof(host_obj)
        else:
            ptr = None
            sz = size
        buf = self.lib.clCreateBuffer(self.context, flags, sz, ptr, ctypes.byref(err))
        if err.value != CL_SUCCESS or not buf:
            raise RuntimeError(f"clCreateBuffer failed: {err.value}")
        self._buffers.append(buf)
        return buf

    def _set_arg(self, idx, val):
        err = self.lib.clSetKernelArg(self.kernel, idx, ctypes.sizeof(val), ctypes.byref(val))
        if err != CL_SUCCESS:
            raise RuntimeError(f"clSetKernelArg({idx}) failed: {err}")

    def run_batch(self):
        """
        Executes one full data-parallel GPU batch (~tens of millions of addresses).
        Reads back ONLY 4 bytes (hit_count) unless a candidate match occurred.
        Returns a list of candidate hits: [(private_key_hex, hash160_bytes, is_compressed)].
        """
        # Launch kernel (zero host->device data transfer!)
        err = self.lib.clEnqueueNDRangeKernel(
            self.queue, self.kernel, 1, None,
            ctypes.byref(self._global_size), ctypes.byref(self._local_size),
            0, None, None
        )
        if err != CL_SUCCESS:
            raise RuntimeError(f"clEnqueueNDRangeKernel failed: {err}")

        # Blocking read of just 4 bytes (hit_count) synchronizes batch completion
        err = self.lib.clEnqueueReadBuffer(
            self.queue, self.buf_hit_count, 1, 0, 4, ctypes.byref(self._hit_count_host), 0, None, None
        )
        if err != CL_SUCCESS:
            raise RuntimeError(f"clEnqueueReadBuffer(hit_count) failed: {err}")

        batch_offset = self.batches_completed * self.batch_steps
        self.batches_completed += 1

        n_hits = self._hit_count_host.value
        if n_hits == 0:
            return []

        # Read back only the actual hit structs and reset hit_count to 0
        count = min(n_hits, MAX_HITS)
        read_bytes = count * HIT_STRUCT.size
        c_hits = (ctypes.c_char * read_bytes).from_buffer(self._hits_host)
        self.lib.clEnqueueReadBuffer(self.queue, self.buf_hits, 1, 0, read_bytes, c_hits, 0, None, None)
        self.lib.clEnqueueWriteBuffer(self.queue, self.buf_hit_count, 1, 0, 4, ctypes.byref(self._zero_uint), 0, None, None)

        results = []
        for idx in range(count):
            tid, step, sym_id, is_comp, h0, h1, h2, h3, h4 = HIT_STRUCT.unpack_from(self._hits_host, idx * HIT_STRUCT.size)
            k_scalar = self.k_inits[tid] + batch_offset + step
            k_exact = reconstruct_private_key(k_scalar, sym_id)
            pk_hex = k_exact.to_bytes(32, "big").hex()
            hash160_bytes = struct.pack("<5I", h0, h1, h2, h3, h4)
            results.append((pk_hex, hash160_bytes, bool(is_comp)))

        return results

    def get_sample_key_hex(self):
        """Returns a live sample private key from thread 0 (zero GPU transfer)."""
        k_cur = self.k_inits[0] + self.batches_completed * self.batch_steps
        return k_cur.to_bytes(32, "big").hex()

    def close(self):
        for buf in getattr(self, "_buffers", []):
            try:
                self.lib.clReleaseMemObject(buf)
            except Exception:
                pass
        self._buffers = []
        for attr, fn in (
            ("kernel", "clReleaseKernel"),
            ("program", "clReleaseProgram"),
            ("queue", "clReleaseCommandQueue"),
            ("context", "clReleaseContext"),
        ):
            obj = getattr(self, attr, None)
            if obj:
                try:
                    getattr(self.lib, fn)(obj)
                except Exception:
                    pass
                setattr(self, attr, None)
