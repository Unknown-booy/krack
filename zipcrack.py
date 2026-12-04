#!/usr/bin/env python3
"""krack — small self-contained ZIP password tester (ZipCrypto + WinZip AES).

ZipCrypto candidates are checked against the 12-byte encryption header
(1-byte oracle); false positives (~1/256) are confirmed with a real
decompression. AES candidates are checked against the 2-byte pw_verify
value (1/65536 false positive); hits are confirmed with a real read.
"""
from __future__ import annotations

import argparse, hashlib, itertools, os, struct, sys, time, zipfile, zlib
from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED

MASK32 = 0xFFFFFFFF

# ---------------------------------------------------------------- ZipCrypto
def _crc_table():
    t = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        t.append(c)
    return t
CRC_TABLE = _crc_table()

class Keys:
    __slots__ = ("k0", "k1", "k2")
    def __init__(self):
        self.k0, self.k1, self.k2 = 0x12345678, 0x23456789, 0x34567890
    def _update(self, b):
        k0 = (self.k0 >> 8) ^ CRC_TABLE[(self.k0 ^ b) & 0xFF]
        k1 = ((self.k1 + (k0 & 0xFF)) * 134775813 + 1) & MASK32
        k2 = (self.k2 >> 8) ^ CRC_TABLE[(self.k2 ^ (k1 >> 24)) & 0xFF]
        self.k0, self.k1, self.k2 = k0, k1, k2
    def init(self, pwd: bytes):
        for b in pwd:
            self._update(b)
    def decrypt_byte(self):
        t = (self.k2 | 2) & MASK32
        return ((t * (t ^ 1)) >> 8) & 0xFF
    def decrypt(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for i, c in enumerate(data):
            p = c ^ self.decrypt_byte()
            self._update(p)
            out[i] = p
        return bytes(out)

def zipcrypto_check(pwd: bytes, header12: bytes, check_byte: int) -> bool:
    k = Keys(); k.init(pwd)
    return k.decrypt(header12)[11] == check_byte

# ---------------------------------------------------------------- WinZip AES
_AES_KEYLEN = {1: 16, 2: 24, 3: 32}     # strength byte -> key length
_AES_SALTLEN = {16: 8, 24: 12, 32: 16}  # key length  -> salt length

def aes_pwcheck(pwd: bytes, salt: bytes, pw_verify: bytes, keylen: int) -> bool:
    """WinZip AES: PBKDF2-HMAC-SHA1(pwd, salt, 1000, 2*keylen+2), last 2 bytes."""
    dk = hashlib.pbkdf2_hmac("sha1", pwd, salt, 1000, 2 * keylen + 2)
    return dk[-2:] == pw_verify

def _parse_aes_extra(extra: bytes):
    """Walk the extra field for 0x9901 and return (keylen, salt_len)."""
    i = 0
    while i + 4 <= len(extra):
        hid, size = struct.unpack_from("<HH", extra, i)
        i += 4
        if hid == 0x9901:
            body = extra[i:i + size]
            if len(body) < 7:
                raise ValueError("truncated 0x9901 AES extra field")
            strength = body[4]           # 1=AES-128, 2=AES-192, 3=AES-256
            keylen = _AES_KEYLEN.get(strength)
            if keylen is None:
                raise ValueError(f"unknown AES strength byte {strength}")
            return keylen, _AES_SALTLEN[keylen]
        i += size
    raise ValueError("0x9901 AES extra field not found in local header")

# ------------------------------------------------------------- ZIP parsing
def inspect_archive(path):
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if not infos:
            raise ValueError("archive has no members")
        encrypted = [i for i in infos if i.flag_bits & 0x1]
        if not encrypted:
            return "plain", None
        kind = "aes" if encrypted[0].compress_type == 99 else "zipcrypto"
        target = min(encrypted, key=lambda i: i.file_size)   # cheapest to verify
        fp = zf.fp
        fp.seek(target.header_offset)
        hdr = fp.read(30)
        if len(hdr) != 30:
            raise ValueError("truncated local header")
        sig, ver, flags, method, mtime, mdate, crc, csize, usize, nlen, elen = \
            struct.unpack("<IHHHHHIIIHH", hdr)
        if sig != 0x04034b50:
            raise ValueError(f"bad local header for {target.filename!r}")
        data_off = target.header_offset + 30 + nlen + elen
        meta = {"member": target.filename}

        if kind == "zipcrypto":
            fp.seek(data_off)
            enc = fp.read(12)
            if len(enc) != 12:
                raise ValueError("truncated ZipCrypto header")
            meta["enc_header"] = enc
            # bit 3 hides the real CRC -> no check byte, fall back to decompress
            meta["check_byte"] = None if (flags & 0x8) else (crc >> 24) & 0xFF

        elif kind == "aes":
            fp.seek(target.header_offset + 30 + nlen)
            extra = fp.read(elen)
            keylen, salt_len = _parse_aes_extra(extra)
            fp.seek(data_off)
            salt = fp.read(salt_len)
            pw_verify = fp.read(2)
            if len(salt) != salt_len or len(pw_verify) != 2:
                raise ValueError("truncated AES salt/verify block")
            meta["salt"] = salt
            meta["pw_verify"] = pw_verify
            meta["keylen"] = keylen

        return kind, meta

class Verifier:
    def __init__(self, zip_path, encoding="utf-8"):
        self.zip_path, self.encoding = zip_path, encoding
        self.kind, self.meta = inspect_archive(zip_path)
        if self.kind == "plain":
            raise ValueError("archive is not encrypted")
        if self.kind == "aes":
            try:
                import pyzipper
            except ImportError as e:
                raise ValueError("AES archive: pip install pyzipper") from e
            self._zf = pyzipper.AESZipFile(zip_path)
        else:
            self._zf = zipfile.ZipFile(zip_path)

    def fast_check(self, pwd: str) -> bool:
        try:
            pb = pwd.encode(self.encoding)
        except UnicodeEncodeError:
            return False
        if self.kind == "zipcrypto" and self.meta.get("check_byte") is not None:
            return zipcrypto_check(pb, self.meta["enc_header"], self.meta["check_byte"])
        if self.kind == "aes":
            return aes_pwcheck(pb, self.meta["salt"],
                               self.meta["pw_verify"], self.meta["keylen"])
        # fallback: streaming zipcrypto (no check byte) or anything else
        try:
            self._zf.read(self.meta["member"], pwd=pb)
            return True
        except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
            return False

    def confirm(self, pwd: str) -> bool:
        try:
            self._zf.read(self.meta["member"], pwd=pwd.encode(self.encoding))
            return True
        except Exception:
            return False

    def extract(self, pwd: str, dest: str):
        self._zf.extractall(path=dest, pwd=pwd.encode(self.encoding))

    def close(self):
        self._zf.close()

def _is_match(v: Verifier, pwd: str) -> bool:
    if not v.fast_check(pwd):
        return False
    if v.kind == "zipcrypto" and v.meta.get("check_byte") is not None:
        return v.confirm(pwd)     # guard the 1/256 false positive
    if v.kind == "aes":
        return v.confirm(pwd)     # guard the 1/65536 false positive
    return True

# ----------------------------------------------------------- candidates
MASK_SETS = {
    "?d": "0123456789",
    "?l": "abcdefghijklmnopqrstuvwxyz",
    "?u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "?s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    "?a": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
          " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
}
def parse_mask(mask):
    out, i = [], 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask) and mask[i:i+2] in MASK_SETS:
            out.append(MASK_SETS[mask[i:i+2]]); i += 2
        else:
            out.append(mask[i]); i += 1
    return out

def gen_brute(charset, min_len, max_len):
    for L in range(min_len, max_len + 1):
        for c in itertools.product(charset, repeat=L):
            yield "".join(c)

def gen_mask(groups):
    for c in itertools.product(*groups):
        yield "".join(c)

def gen_dict(path):
    with open(path, "r", encoding="latin-1", newline="") as f:
        for line in f:
            if line.endswith("\n"):
                line = line[:-1]
                if line.endswith("\r"):
                    line = line[:-1]
            if line:
                yield line

# --------------------------------------------------------- parallelism
_worker: Verifier | None = None
def _init_worker(zip_path, encoding):
    global _worker
    _worker = Verifier(zip_path, encoding)

def _check_chunk(chunk):
    for pwd in chunk:
        if _is_match(_worker, pwd):
            return pwd
    return None

def _chunks(iterable, size):
    it = iter(iterable)
    while True:
        c = list(itertools.islice(it, size))
        if not c:
            return
        yield c

def _report(n, total, start):
    rate = n / max(time.time() - start, 1e-9)
    if total:
        eta = (total - n) / rate if rate else 0
        print(f"\r[{n}/{total}] {100*n/total:5.1f}% {rate:,.0f}/s ETA {eta:,.0f}s",
              end="", flush=True)
    else:
        print(f"\r[{n}] {rate:,.0f}/s", end="", flush=True)

def run_serial(v, candidates, total, log_every=2000):
    start, n = time.time(), 0
    for pwd in candidates:
        n += 1
        if _is_match(v, pwd):
            return pwd, n, time.time() - start
        if n % log_every == 0:
            _report(n, total, start)
    return None, n, time.time() - start

def run_parallel(zip_path, encoding, candidates, total, workers, chunk, log_every=2000):
    start, completed = time.time(), 0
    ex = ProcessPoolExecutor(workers, initializer=_init_worker,
                             initargs=(zip_path, encoding))
    try:
        pending = set()
        chunk_iter = _chunks(candidates, chunk)
        while True:
            while len(pending) < workers * 4:        # bounded submission
                try:
                    pending.add(ex.submit(_check_chunk, next(chunk_iter)))
                except StopIteration:
                    break
            if not pending:
                break
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for f in done:
                completed += 1
                result = f.result()
                if result is not None:
                    return result, completed * chunk, time.time() - start
                if completed * chunk % log_every < chunk:
                    _report(completed * chunk, total, start)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return None, completed * chunk, time.time() - start

# ----------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description="ZIP password tester")
    ap.add_argument("zip")
    ap.add_argument("--mode", choices=("brute", "mask", "dict"), default="dict")
    ap.add_argument("--charset", default="0123456789")
    ap.add_argument("--min-len", type=int, default=1)
    ap.add_argument("--max-len", type=int, default=6)
    ap.add_argument("--mask", default="?d?d?d?d?d?d")
    ap.add_argument("--wordlist", default="/usr/share/wordlists/rockyou.txt")
    ap.add_argument("--encoding", default="utf-8",
                    help="utf-8, cp437, latin-1 — try another if a known pwd fails")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--chunk", type=int, default=1000)
    ap.add_argument("--skip", type=int, default=0, help="skip first N candidates (resume)")
    ap.add_argument("--extract", metavar="DIR")
    args = ap.parse_args(argv)

    v = None
    try:
        v = Verifier(args.zip, args.encoding)
        print(f"archive    : {args.zip}")
        print(f"encryption : {v.kind}")
        print(f"test file  : {v.meta['member']!r}")
        if v.kind == "aes":
            print(f"aes keylen : {v.meta['keylen'] * 8}-bit  (fast-check via pw_verify)")

        if args.mode == "brute":
            candidates = gen_brute(args.charset, args.min_len, args.max_len)
            total = sum(len(args.charset) ** L for L in range(args.min_len, args.max_len + 1))
        elif args.mode == "mask":
            groups = parse_mask(args.mask)
            total = 1
            for g in groups:
                total *= len(g)
            candidates = gen_mask(groups)
        else:
            candidates = gen_dict(args.wordlist)
            total = None

        if args.skip:
            candidates = itertools.islice(candidates, args.skip, None)
        elif _is_match(v, ""):
            print("\nfound: '' (empty password)")
            if args.extract:
                v.extract("", args.extract)
                print(f"extracted to {args.extract}")
            return 0

        if args.workers <= 1:
            pwd, n, elapsed = run_serial(v, candidates, total)
        else:
            pwd, n, elapsed = run_parallel(args.zip, args.encoding, candidates,
                                           total, args.workers, args.chunk)
        print()
        if pwd is None:
            print(f"not found after ~{n} attempts in {elapsed:.1f}s")
            return 1
        print(f"found: {pwd!r} after ~{n} attempts in {elapsed:.1f}s")
        if args.extract:
            v.extract(pwd, args.extract)
            print(f"extracted to {args.extract}")
        return 0
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        if v is not None:
            v.close()

if __name__ == "__main__":
    sys.exit(main())