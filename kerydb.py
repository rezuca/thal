#!/usr/bin/env python3
"""
kerydb.py - Ultra-lite, encrypted, multi-process, relational + BM25 + KV + TTL-cache
embedded database built for Kerykon (Termux/Android, Linux, macOS, Windows).

Combines the best of SQLite and modern AI-agent vaults in a single zero-dependency file:
  1. Authenticated Encryption at Rest:
       - Auto-activates hardware-accelerated AES-256-GCM if `cryptography` is installed.
       - Zero-dependency stdlib fallback: PBKDF2-HMAC-SHA256 (200k iters) +
         HMAC-SHA256-CTR + HMAC-SHA256 (Encrypt-then-MAC).
       - Encrypts snapshots, sequence-bound WAL frames, AND cold blob pages.
  2. True Multi-Process Concurrency (Readers + Writer):
       - Shared read locks (LOCK_SH) for concurrent multi-process reads + exclusive
         write locks (LOCK_EX) with incremental O(delta) WAL tail sync.
       - Safe across Kerykon CLI + `kerykon bot` + `kerykon mcp` + `/routines`.
  3. Cold-Body Disk Paging (Low-RAM Scale):
       - Large document bodies (>2 KB) are compressed, encrypted, and paged to
         `<db>.blobs` with a bounded LRU cache so memory stays tiny on phones.
  4. Built-in Relational SQL Engine (`db.sql(...)`):
       - CREATE/DROP TABLE, CREATE INDEX, PRIMARY KEY, NOT NULL, UNIQUE,
         FOREIGN KEY (RESTRICT & ON DELETE CASCADE), INSERT, UPDATE, DELETE,
         SELECT with INNER/LEFT JOIN, WHERE (AND/OR/LIKE/IN/IS NULL), GROUP BY,
         COUNT/SUM/AVG/MIN/MAX, ORDER BY, LIMIT/OFFSET, and `?` parameterization.
  5. Agent-Native Vault + BM25 + O(1) 0-Token Reply Cache:
       - Incremental BM25 full-text search (zero FTS5 build errors) with namespace,
         tag, metadata `where`, prefix fallback, and recency boost.
       - O(1) TTL + LRU `reply_cache`, document TTLs, atomic `transaction()`,
         `rekey()`, `backup_to()`, `verify()`, and safe read-only SQLite migration.
"""

from __future__ import annotations

import copy
import hashlib
import heapq
import hmac
import json
import math
import os
import re
import sqlite3
import struct
import tempfile
import threading
import time
import uuid
import zlib
from collections import OrderedDict
from contextlib import contextmanager
from typing import Any, Dict, Generator, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import fcntl  # POSIX (Termux / Linux / macOS)
except ImportError:
    fcntl = None  # Windows fallback

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    HAS_AESGCM = True
except ImportError:
    _AESGCM = None
    HAS_AESGCM = False

__all__ = ["KeryDB", "KeryDBError", "KeryDBSecurityError", "HAS_AESGCM"]

_SNAP_MAGIC_PLAIN = b"KDB3"
_SNAP_MAGIC_PLAIN_V2 = b"KDB2"
_SNAP_MAGIC_ENC_V2 = b"KDE2"
_SNAP_MAGIC_ENC = b"KDE3"

_CIPHER_STDLIB = 1
_CIPHER_AESGCM = 2

_SALT_LEN = 16
_NONCE_LEN_STDLIB = 16
_NONCE_LEN_AESGCM = 12
_TAG_LEN_STDLIB = 32
_TAG_LEN_AESGCM = 16
_PBKDF2_ITERS = 200_000

_WAL_HDR = struct.Struct("<II")  # (frame_len, flags): 0=plain, 1=stdlib, 2=aesgcm
_NS_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_SUPPORTED_SQL_TYPES = frozenset({"INT", "INTEGER", "REAL", "FLOAT", "TEXT", "BLOB", "NULL"})
_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has",
    "he", "in", "is", "it", "its", "of", "on", "or", "that", "the", "to",
    "was", "were", "will", "with",
})

_DEFAULT_MAX_FRAME_BYTES = 8 * 1024 * 1024
_DEFAULT_MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024


class KeryDBError(Exception):
    """Raised on KeryDB storage, SQL, schema, or API errors."""


class KeryDBSecurityError(KeryDBError):
    """Raised on authentication, decryption, tamper, symlink, or quota violations."""


# ----------------------------------------------------------------------
# Authenticated Encryption Backends (AES-256-GCM Fast Path + Stdlib Fallback)
# ----------------------------------------------------------------------

class _StdlibCipher:
    cipher_id: int = _CIPHER_STDLIB
    name: str = "stdlib"

    def __init__(self, passphrase: str, salt: bytes) -> None:
        if not passphrase:
            raise KeryDBSecurityError("Passphrase cannot be empty")
        if len(salt) != _SALT_LEN:
            raise KeryDBSecurityError("Invalid KDF salt length")
        self.salt = salt
        dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ITERS, dklen=64)
        self._enc_key = dk[:32]
        self._mac_key = dk[32:]

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        blocks = (length + 31) // 32
        enc_key = self._enc_key
        out = bytearray()
        pack_u64 = struct.Struct(">Q").pack
        for ctr in range(blocks):
            out.extend(hmac.new(enc_key, nonce + pack_u64(ctr), "sha256").digest())
        return bytes(out[:length])

    @staticmethod
    def _xor_bytes(data: bytes, mask: bytes) -> bytes:
        if not data:
            return b""
        n = len(data)
        return (int.from_bytes(data, "big") ^ int.from_bytes(mask, "big")).to_bytes(n, "big")

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(_NONCE_LEN_STDLIB)
        ct = self._xor_bytes(plaintext, self._keystream(nonce, len(plaintext)))
        tag = hmac.new(self._mac_key, aad + nonce + ct, "sha256").digest()
        return nonce + tag + ct

    def open(self, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < _NONCE_LEN_STDLIB + _TAG_LEN_STDLIB:
            raise KeryDBSecurityError("Ciphertext truncated")
        nonce = blob[:_NONCE_LEN_STDLIB]
        tag = blob[_NONCE_LEN_STDLIB : _NONCE_LEN_STDLIB + _TAG_LEN_STDLIB]
        ct = blob[_NONCE_LEN_STDLIB + _TAG_LEN_STDLIB :]
        expected = hmac.new(self._mac_key, aad + nonce + ct, "sha256").digest()
        if not hmac.compare_digest(tag, expected):
            raise KeryDBSecurityError("Authentication failed: wrong passphrase or tampered data")
        return self._xor_bytes(ct, self._keystream(nonce, len(ct)))


class _AESGCMCipher:
    cipher_id: int = _CIPHER_AESGCM
    name: str = "aesgcm"

    def __init__(self, passphrase: str, salt: bytes) -> None:
        if not HAS_AESGCM or _AESGCM is None:
            raise KeryDBSecurityError(
                "AES-256-GCM requires the 'cryptography' package; install it or use cipher='stdlib'"
            )
        if not passphrase:
            raise KeryDBSecurityError("Passphrase cannot be empty")
        if len(salt) != _SALT_LEN:
            raise KeryDBSecurityError("Invalid KDF salt length")
        self.salt = salt
        key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ITERS, dklen=32)
        self._aead = _AESGCM(key)

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(_NONCE_LEN_AESGCM)
        return nonce + self._aead.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < _NONCE_LEN_AESGCM + _TAG_LEN_AESGCM:
            raise KeryDBSecurityError("Ciphertext truncated")
        nonce = blob[:_NONCE_LEN_AESGCM]
        ct_and_tag = blob[_NONCE_LEN_AESGCM:]
        try:
            return self._aead.decrypt(nonce, ct_and_tag, aad)
        except Exception as exc:
            raise KeryDBSecurityError("Authentication failed: wrong passphrase or tampered data") from exc


def _build_cipher(passphrase: str, salt: bytes, mode: str) -> Any:
    m = mode.strip().lower()
    if m == "auto":
        return _AESGCMCipher(passphrase, salt) if HAS_AESGCM else _StdlibCipher(passphrase, salt)
    if m == "aesgcm":
        return _AESGCMCipher(passphrase, salt)
    if m == "stdlib":
        return _StdlibCipher(passphrase, salt)
    raise KeryDBError(f"Unsupported cipher mode: {mode!r}")


def _cipher_from_id(cipher_id: int, passphrase: str, salt: bytes) -> Any:
    if cipher_id == _CIPHER_STDLIB:
        return _StdlibCipher(passphrase, salt)
    if cipher_id == _CIPHER_AESGCM:
        return _AESGCMCipher(passphrase, salt)
    raise KeryDBSecurityError(f"Unsupported cipher id: {cipher_id}")


# ----------------------------------------------------------------------
# Hardened File Helpers
# ----------------------------------------------------------------------

def _reject_symlink(path: str) -> None:
    if path and os.path.islink(path):
        raise KeryDBSecurityError(f"Refusing to follow symlink: {path}")


def _open_secure(path: str, flags: int, mode_str: str):
    _reject_symlink(path)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    return os.fdopen(fd, mode_str)


def _safe_decompress(data: bytes, max_bytes: int) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or not d.eof:
        raise KeryDBSecurityError(f"Decompressed payload exceeds safety limit ({max_bytes} bytes)")
    return out


# ----------------------------------------------------------------------
# Incremental BM25 Full-Text Index
# ----------------------------------------------------------------------

def _tokenize(text: str) -> List[str]:
    if not text:
        return []
    tokens: List[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        if len(raw) < 2 or raw in _STOPWORDS:
            continue
        tok = raw
        if len(tok) > 5 and tok.endswith("ing"):
            tok = tok[:-3]
        elif len(tok) > 4 and tok.endswith("ed"):
            tok = tok[:-2]
        elif len(tok) > 4 and tok.endswith("es"):
            tok = tok[:-2]
        elif len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
            tok = tok[:-1]
        tokens.append(tok)
    return tokens


class _BM25Index:
    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self._postings: Dict[str, Dict[str, int]] = {}
        self._doc_len: Dict[str, int] = {}
        self._doc_terms: Dict[str, List[str]] = {}
        self._total_len: int = 0

    def clear(self) -> None:
        self._postings.clear()
        self._doc_len.clear()
        self._doc_terms.clear()
        self._total_len = 0

    def remove(self, doc_id: str) -> None:
        terms = self._doc_terms.pop(doc_id, None)
        if terms is None:
            return
        self._total_len -= self._doc_len.pop(doc_id, 0)
        for t in terms:
            bucket = self._postings.get(t)
            if bucket is not None:
                bucket.pop(doc_id, None)
                if not bucket:
                    self._postings.pop(t, None)

    def upsert(self, doc_id: str, text: str) -> None:
        self.remove(doc_id)
        tokens = _tokenize(text)
        if not tokens:
            return
        tf: Dict[str, int] = {}
        for tok in tokens:
            tf[tok] = tf.get(tok, 0) + 1
        self._doc_len[doc_id] = len(tokens)
        self._total_len += len(tokens)
        self._doc_terms[doc_id] = list(tf.keys())
        for tok, freq in tf.items():
            bucket = self._postings.get(tok)
            if bucket is None:
                bucket = {}
                self._postings[tok] = bucket
            bucket[doc_id] = freq

    def score_query(self, query: str) -> Dict[str, float]:
        q_tokens = _tokenize(query)
        n_docs = len(self._doc_len)
        if not q_tokens or n_docs == 0:
            return {}
        avgdl = self._total_len / n_docs if n_docs else 1.0
        k1, b = self.k1, self.b
        base = k1 * (1.0 - b)
        scale = k1 * b / avgdl
        k1_plus_1 = k1 + 1.0
        doc_len = self._doc_len
        scores: Dict[str, float] = {}
        seen: Set[str] = set()
        for tok in q_tokens:
            if tok in seen:
                continue
            seen.add(tok)
            postings = self._postings.get(tok)
            if not postings:
                for mt in [t for t in self._postings if t.startswith(tok)][:8]:
                    self._add_term_scores(self._postings[mt], n_docs, doc_len, base, scale, k1_plus_1, scores, 0.7)
                continue
            self._add_term_scores(postings, n_docs, doc_len, base, scale, k1_plus_1, scores, 1.0)
        return scores

    @staticmethod
    def _add_term_scores(
        postings: Dict[str, int],
        n_docs: int,
        doc_len: Dict[str, int],
        base: float,
        scale: float,
        k1_plus_1: float,
        scores: Dict[str, float],
        weight: float,
    ) -> None:
        df = len(postings)
        coeff = weight * math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5)) * k1_plus_1
        scores_get = scores.get
        for doc_id, tf in postings.items():
            scores[doc_id] = scores_get(doc_id, 0.0) + (coeff * tf) / (tf + base + scale * doc_len[doc_id])


# ----------------------------------------------------------------------
# SQL Parsing & Evaluation Helpers
# ----------------------------------------------------------------------

def _sql_split_csv(text: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    in_str = False
    depth = 0
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            buf.append(ch)
            if in_str and i + 1 < n and text[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            in_str = not in_str
        elif not in_str and ch == "(":
            depth += 1
            buf.append(ch)
        elif not in_str and ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif not in_str and depth == 0 and ch == ",":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if in_str:
        raise KeryDBError("Unterminated string literal in SQL")
    tail = "".join(buf).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _sql_format_lit(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (int, float)):
        return str(val)
    return "'" + str(val).replace("'", "''") + "'"


def _sql_bind_params(sql: str, params: Sequence[Any]) -> str:
    if not params:
        return sql
    out: List[str] = []
    in_str = False
    p_idx = 0
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_str and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_str = not in_str
        elif ch == "?" and not in_str:
            if p_idx >= len(params):
                raise KeryDBError("Not enough SQL parameters")
            out.append(_sql_format_lit(params[p_idx]))
            p_idx += 1
        else:
            out.append(ch)
        i += 1
    if p_idx != len(params):
        raise KeryDBError("Too many SQL parameters")
    return "".join(out)


def _sql_parse_lit(token: str) -> Any:
    tok = token.strip()
    if not tok:
        raise KeryDBError("Empty SQL literal")
    up = tok.upper()
    if up == "NULL":
        return None
    if up == "TRUE":
        return 1
    if up == "FALSE":
        return 0
    if len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
        return tok[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", tok):
        return int(tok)
    if re.fullmatch(r"-?\d+\.\d+", tok):
        return float(tok)
    raise KeryDBError(f"Invalid SQL literal: {token!r}")


def _sql_coerce(val: Any, ctype: str) -> Any:
    if val is None:
        return None
    t = ctype.upper()
    if t in ("INT", "INTEGER"):
        if isinstance(val, bool):
            return int(val)
        if isinstance(val, float) and not val.is_integer():
            raise KeryDBError(f"Cannot store {val!r} as {t}")
        try:
            return int(val)
        except (TypeError, ValueError) as exc:
            raise KeryDBError(f"Cannot store {val!r} as {t}") from exc
    if t in ("REAL", "FLOAT"):
        try:
            return float(val)
        except (TypeError, ValueError) as exc:
            raise KeryDBError(f"Cannot store {val!r} as {t}") from exc
    if t == "TEXT":
        return str(val)
    return val


def _sql_resolve_col(row: Dict[str, Any], col_ref: str) -> Any:
    c = col_ref.strip()
    if c in row:
        return row[c]
    # Try suffix match if unqualified column exists in joined row
    if "." not in c:
        matches = [v for k, v in row.items() if k.endswith("." + c)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise KeryDBError(f"Ambiguous column: {c}")
    raise KeryDBError(f"Unknown column: {c}")


def _sql_eval_atom(row: Dict[str, Any], cond: str) -> bool:
    c = cond.strip()
    m_null = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.]*)\s+IS\s+(NOT\s+)?NULL", c, flags=re.I)
    if m_null:
        val = _sql_resolve_col(row, m_null.group(1))
        return (val is not None) if m_null.group(2) else (val is None)

    m_in = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.]*)\s+(NOT\s+)?IN\s*\((.+)\)", c, flags=re.I | re.S)
    if m_in:
        val = _sql_resolve_col(row, m_in.group(1))
        choices = {_sql_parse_lit(x) for x in _sql_split_csv(m_in.group(3))}
        hit = val in choices
        return (not hit) if m_in.group(2) else hit

    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.]*)\s*(=|!=|<>|<=|>=|<|>|LIKE)\s*(.+)", c, flags=re.I)
    if not m:
        raise KeryDBError(f"Unsupported WHERE condition: {cond!r}")
    left = _sql_resolve_col(row, m.group(1))
    op = m.group(2).upper()
    right = _sql_parse_lit(m.group(3))
    if left is None or right is None:
        return False
    if op == "=":
        return left == right
    if op in ("!=", "<>"):
        return left != right
    if op == "<":
        return left < right
    if op == "<=":
        return left <= right
    if op == ">":
        return left > right
    if op == ">=":
        return left >= right
    if op == "LIKE":
        pat = "^" + re.escape(str(right)).replace("%", ".*").replace("_", ".") + "$"
        return bool(re.match(pat, str(left), flags=re.I | re.S))
    return False


def _sql_eval_where(row: Dict[str, Any], clause: Optional[str]) -> bool:
    if not clause:
        return True
    or_branches = re.split(r"\s+OR\s+(?=(?:[^']*'[^']*')*[^']*$)", clause, flags=re.I)
    for branch in or_branches:
        and_terms = re.split(r"\s+AND\s+(?=(?:[^']*'[^']*')*[^']*$)", branch, flags=re.I)
        if all(_sql_eval_atom(row, term) for term in and_terms):
            return True
    return False


# ----------------------------------------------------------------------
# Main KeryDB v3 Engine
# ----------------------------------------------------------------------

class KeryDB:
    """
    Ultra-lite, encrypted, multi-process, relational + BM25 + KV + TTL-cache database.
    """

    def __init__(
        self,
        path: str = ":memory:",
        *,
        passphrase: Optional[str] = None,
        cipher: str = "auto",
        sync_wal: bool = True,
        compact_every: int = 500,
        max_cache_items: int = 2000,
        inline_blob_threshold: int = 2048,
        max_blob_cache: int = 256,
        multi_process: bool = True,
        max_frame_bytes: int = _DEFAULT_MAX_FRAME_BYTES,
        max_snapshot_bytes: int = _DEFAULT_MAX_SNAPSHOT_BYTES,
    ) -> None:
        self.path = os.path.expanduser(path) if path != ":memory:" else ":memory:"
        self.wal_path = f"{self.path}.wal" if self.path != ":memory:" else ""
        self.blob_path = f"{self.path}.blobs" if self.path != ":memory:" else ""
        self.lock_path = f"{self.path}.lock" if self.path != ":memory:" else ""
        self.sync_wal = sync_wal
        self.compact_every = max(10, int(compact_every))
        self.max_cache_items = max(16, int(max_cache_items))
        self.inline_blob_threshold = max(256, int(inline_blob_threshold))
        self.max_blob_cache = max(16, int(max_blob_cache))
        self.multi_process = bool(multi_process)
        self.max_frame_bytes = max(4096, int(max_frame_bytes))
        self.max_snapshot_bytes = max(65536, int(max_snapshot_bytes))

        if passphrase is not None and passphrase == "":
            raise KeryDBSecurityError("Passphrase cannot be empty; pass None for unencrypted mode")
        self._passphrase: Optional[str] = passphrase
        self._cipher_mode: str = cipher
        self._cipher: Optional[Any] = None
        self._rlock = threading.RLock()
        self._lock_fd: Optional[int] = None
        self._proc_lock_depth: int = 0
        self._proc_lock_mode: int = 0  # 0=none, 1=SH, 2=EX

        self._snap_sig: Optional[Tuple[int, int, int]] = None
        self._wal_offset: int = 0
        self._wal_ops: int = 0
        self._wal_seq: int = 0

        self._tx_buffer: Optional[List[Dict[str, Any]]] = None
        self._tx_snapshot: Optional[Tuple[Any, ...]] = None
        self._closed: bool = False

        # Core state
        self._docs: Dict[str, Dict[str, Any]] = {}
        self._ns_index: Dict[str, Set[str]] = {}
        self._kv: Dict[str, Any] = {}
        self._cache: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self._tables: Dict[str, Dict[str, Any]] = {}
        self._views: Dict[str, str] = {}
        self._sql_indexes: Dict[str, Dict[Tuple[str, ...], Dict[Any, List[int]]]] = {}
        self._sql_plan_cache: Dict[str, Any] = {}
        self._blob_lru: OrderedDict[Tuple[int, int], str] = OrderedDict()
        self._index = _BM25Index()

        if self.path != ":memory:":
            for p in (self.path, self.wal_path, self.blob_path, self.lock_path):
                _reject_symlink(p)
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            self._open_lock_fd()
            if not self.multi_process and self._lock_fd is not None and fcntl is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX)
                self._proc_lock_depth = 1
                self._proc_lock_mode = 2
            try:
                with self._file_lock(exclusive=True):
                    self._load_full()
                    if self._passphrase and self._cipher is None:
                        self._cipher = _build_cipher(self._passphrase, os.urandom(_SALT_LEN), self._cipher_mode)
                        self._compact_locked()
            except Exception:
                self._close_lock_fd()
                raise
        elif self._passphrase:
            self._cipher = _build_cipher(self._passphrase, os.urandom(_SALT_LEN), self._cipher_mode)

    @property
    def encrypted(self) -> bool:
        return self._cipher is not None

    @property
    def cipher_name(self) -> str:
        return self._cipher.name if self._cipher is not None else "none"

    # ------------------------------------------------------------------
    # Multi-Process Reader-Writer File Locking + Incremental WAL Sync
    # ------------------------------------------------------------------

    def _open_lock_fd(self) -> None:
        if not self.lock_path or fcntl is None:
            return
        _reject_symlink(self.lock_path)
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        self._lock_fd = os.open(self.lock_path, flags, 0o600)

    def _close_lock_fd(self) -> None:
        if self._lock_fd is not None:
            try:
                if fcntl is not None and self._proc_lock_depth > 0:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None
                self._proc_lock_depth = 0
                self._proc_lock_mode = 0

    @contextmanager
    def _file_lock(self, *, exclusive: bool) -> Generator[None, None, None]:
        """Re-entrant thread + POSIX reader/writer (LOCK_SH / LOCK_EX) lock."""
        with self._rlock:
            self._ensure_open()
            if not self.multi_process or self._lock_fd is None or fcntl is None:
                yield
                return
            needed = 2 if exclusive else 1
            prev_depth = self._proc_lock_depth
            prev_mode = self._proc_lock_mode
            if prev_depth == 0 or needed > prev_mode:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX if needed == 2 else fcntl.LOCK_SH)
                self._proc_lock_mode = needed
            self._proc_lock_depth += 1
            try:
                yield
            finally:
                self._proc_lock_depth -= 1
                if self._proc_lock_depth == 0:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                    self._proc_lock_mode = 0

    def _stat_sig(self, p: str) -> Optional[Tuple[int, int, int]]:
        try:
            st = os.stat(p)
            return (st.st_ino, st.st_size, st.st_mtime_ns)
        except FileNotFoundError:
            return None

    def _sync_from_disk_locked(self) -> None:
        """Incrementally sync changes written by other OS processes (O(delta))."""
        if not self.multi_process or self.path == ":memory:" or self._tx_buffer is not None:
            return
        cur_sig = self._stat_sig(self.path)
        if cur_sig != self._snap_sig:
            self._load_full()
            return
        try:
            wsize = os.stat(self.wal_path).st_size
        except FileNotFoundError:
            wsize = 0
        if wsize < self._wal_offset:
            self._load_full()
        elif wsize > self._wal_offset:
            self._replay_wal_from(self._wal_offset, incremental=True)

    def _ensure_open(self) -> None:
        if self._closed:
            raise KeryDBError("Database is closed")

    def __enter__(self) -> "KeryDB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._rlock:
            if self._closed:
                return
            if self._tx_buffer is not None:
                self._rollback_internal()
            if self.path != ":memory:" and self._wal_ops > 0:
                with self._file_lock(exclusive=True):
                    self._sync_from_disk_locked()
                    self._compact_locked()
            self._close_lock_fd()
            self._closed = True

    # ------------------------------------------------------------------
    # Cold-Body Disk Paging (<db>.blobs) with Encrypted LRU Cache
    # ------------------------------------------------------------------

    def _write_blob_locked(self, text: str) -> List[int]:
        raw = zlib.compress(text.encode("utf-8"), level=1)
        with _open_secure(self.blob_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, "ab") as f:
            offset = f.tell()
            aad = b"KDBB3" + struct.pack(">Q", offset)
            if self._cipher is not None:
                body = bytes([self._cipher.cipher_id]) + self._cipher.seal(raw, aad=aad)
            else:
                body = b"\x00" + hashlib.sha256(aad + raw).digest() + raw
            f.write(body)
            if self.sync_wal:
                f.flush()
                os.fsync(f.fileno())
            length = len(body)
        key = (offset, length)
        self._blob_lru[key] = text
        self._blob_lru.move_to_end(key)
        while len(self._blob_lru) > self.max_blob_cache:
            self._blob_lru.popitem(last=False)
        return [offset, length]

    def _read_blob_locked(self, ref: List[int]) -> str:
        offset, length = int(ref[0]), int(ref[1])
        key = (offset, length)
        cached = self._blob_lru.get(key)
        if cached is not None:
            self._blob_lru.move_to_end(key)
            return cached
        _reject_symlink(self.blob_path)
        with open(self.blob_path, "rb") as f:
            f.seek(offset)
            body = f.read(length)
        if len(body) != length or length < 2:
            raise KeryDBSecurityError("Truncated cold blob page")
        flag = body[0]
        payload = body[1:]
        aad = b"KDBB3" + struct.pack(">Q", offset)
        if flag in (_CIPHER_STDLIB, _CIPHER_AESGCM):
            if self._cipher is None or self._cipher.cipher_id != flag:
                raise KeryDBSecurityError("Blob cipher mismatch")
            raw = self._cipher.open(payload, aad=aad)
        elif flag == 0:
            digest, raw = payload[:_TAG_LEN_STDLIB], payload[_TAG_LEN_STDLIB:]
            if not hmac.compare_digest(digest, hashlib.sha256(aad + raw).digest()):
                raise KeryDBSecurityError("Corrupted cold blob page")
        else:
            raise KeryDBSecurityError("Invalid blob page flag")
        text = _safe_decompress(raw, self.max_frame_bytes).decode("utf-8")
        self._blob_lru[key] = text
        self._blob_lru.move_to_end(key)
        while len(self._blob_lru) > self.max_blob_cache:
            self._blob_lru.popitem(last=False)
        return text

    def _hydrate_doc_locked(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        out = copy.deepcopy(doc)
        ref = out.pop("_blob", None)
        if ref is not None:
            out["text"] = self._read_blob_locked(ref)
        return out

    # ------------------------------------------------------------------
    # Persistence: Snapshot + Sequence-Bound WAL
    # ------------------------------------------------------------------

    def _load_full(self) -> None:
        self._docs = {}
        self._kv = {}
        self._cache = OrderedDict()
        self._tables = {}
        self._views = {}
        self._sql_plan_cache.clear()
        self._wal_ops = 0
        self._wal_seq = 0
        self._wal_offset = 0
        self._blob_lru.clear()

        if os.path.exists(self.path):
            _reject_symlink(self.path)
            with open(self.path, "rb") as f:
                raw = f.read()
            if len(raw) < 4:
                raise KeryDBSecurityError(f"Truncated KeryDB file: {self.path}")
            magic = raw[:4]
            if magic == _SNAP_MAGIC_ENC:
                if not self._passphrase:
                    raise KeryDBSecurityError("Passphrase required to open encrypted KeryDB")
                cipher_id = raw[4]
                salt = raw[5 : 5 + _SALT_LEN]
                self._cipher = _cipher_from_id(cipher_id, self._passphrase, salt)
                compressed = self._cipher.open(raw[5 + _SALT_LEN :], aad=raw[: 5 + _SALT_LEN])
            elif magic == _SNAP_MAGIC_ENC_V2:
                if not self._passphrase:
                    raise KeryDBSecurityError("Passphrase required to open encrypted KeryDB")
                salt = raw[4 : 4 + _SALT_LEN]
                self._cipher = _StdlibCipher(self._passphrase, salt)
                compressed = self._cipher.open(raw[4 + _SALT_LEN :], aad=_SNAP_MAGIC_ENC_V2 + salt)
            elif magic in (_SNAP_MAGIC_PLAIN, _SNAP_MAGIC_PLAIN_V2):
                if self._passphrase:
                    raise KeryDBSecurityError("Database is unencrypted; open without passphrase then call rekey()")
                expected_hash = raw[4 : 4 + _TAG_LEN_STDLIB]
                compressed = raw[4 + _TAG_LEN_STDLIB :]
                if not hmac.compare_digest(expected_hash, hashlib.sha256(magic + compressed).digest()):
                    raise KeryDBSecurityError("Corrupted KeryDB snapshot SHA-256 digest")
            else:
                raise KeryDBSecurityError(f"Unrecognized KeryDB magic header: {magic!r}")

            state = json.loads(_safe_decompress(compressed, self.max_snapshot_bytes).decode("utf-8"))
            self._docs = state.get("docs", {})
            self._kv = state.get("kv", {})
            self._cache = OrderedDict(state.get("cache", []))
            self._tables = state.get("tables", {})
            self._views = state.get("views", {})
            self._snap_sig = self._stat_sig(self.path)
        else:
            self._snap_sig = None

        if os.path.exists(self.wal_path):
            self._replay_wal_from(0, incremental=False)

        self._rebuild_all_indexes()
        self._prune_expired_in_memory()

    @staticmethod
    def _wal_aad(seq: int, flags: int) -> bytes:
        return b"KDBW3" + struct.pack(">QB", seq, flags)

    def _replay_wal_from(self, start_offset: int, *, incremental: bool) -> None:
        _reject_symlink(self.wal_path)
        with open(self.wal_path, "rb") as f:
            f.seek(start_offset)
            data = f.read()

        pos = 0
        valid_rel = 0
        seq = self._wal_seq if incremental else 0
        total = len(data)
        while pos + _WAL_HDR.size <= total:
            frame_len, flags = _WAL_HDR.unpack_from(data, pos)
            if frame_len == 0 or frame_len > self.max_frame_bytes:
                break
            end = pos + _WAL_HDR.size + frame_len
            if end > total:
                break
            body = data[pos + _WAL_HDR.size : end]
            try:
                if flags in (_CIPHER_STDLIB, _CIPHER_AESGCM):
                    if self._cipher is None or self._cipher.cipher_id != flags:
                        raise KeryDBSecurityError("WAL encryption mode mismatch")
                    payload = self._cipher.open(body, aad=self._wal_aad(seq, flags))
                elif flags == 0:
                    if self._cipher is not None:
                        raise KeryDBSecurityError("Plaintext WAL rejected in encrypted vault")
                    digest, payload = body[:_TAG_LEN_STDLIB], body[_TAG_LEN_STDLIB:]
                    if not hmac.compare_digest(digest, hashlib.sha256(self._wal_aad(seq, 0) + payload).digest()):
                        break
                else:
                    break
                frame = json.loads(payload.decode("utf-8"))
            except (KeryDBSecurityError, UnicodeDecodeError, json.JSONDecodeError):
                if flags in (_CIPHER_STDLIB, _CIPHER_AESGCM) and end < total:
                    raise KeryDBSecurityError(f"Tampered WAL frame detected at sequence {seq}")
                break

            self._apply_op(frame, index=incremental)
            seq += 1
            self._wal_ops += 1
            pos = end
            valid_rel = pos

        self._wal_seq = seq
        self._wal_offset = start_offset + valid_rel

        if valid_rel < total and self._proc_lock_mode == 2:
            with open(self.wal_path, "r+b") as f:
                f.truncate(self._wal_offset)
                if self.sync_wal:
                    f.flush()
                    os.fsync(f.fileno())

    def _encode_op_checked(self, op: Dict[str, Any]) -> bytes:
        try:
            payload = json.dumps(op, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise KeryDBError(f"Value is not JSON-serializable: {exc}") from exc
        if len(payload) > self.max_frame_bytes:
            raise KeryDBSecurityError(f"Operation exceeds max_frame_bytes ({self.max_frame_bytes})")
        return payload

    def _append_wal_locked(self, op: Dict[str, Any], payload: Optional[bytes] = None) -> None:
        if self.path == ":memory:":
            return
        raw_payload = payload if payload is not None else self._encode_op_checked(op)
        if self._cipher is not None:
            flags = self._cipher.cipher_id
            body = self._cipher.seal(raw_payload, aad=self._wal_aad(self._wal_seq, flags))
        else:
            flags = 0
            body = hashlib.sha256(self._wal_aad(self._wal_seq, 0) + raw_payload).digest() + raw_payload
        frame = _WAL_HDR.pack(len(body), flags) + body

        with _open_secure(self.wal_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, "ab") as f:
            f.write(frame)
            if self.sync_wal:
                f.flush()
                os.fsync(f.fileno())
            self._wal_offset = f.tell()
        self._wal_seq += 1
        self._wal_ops += 1
        if self._wal_ops >= self.compact_every:
            self._compact_locked()

    def _serialize_snapshot_blob(self, *, inline_blobs: bool = False) -> bytes:
        if inline_blobs:
            docs_out = {
                did: (self._hydrate_doc_locked(d) if "_blob" in d else d)
                for did, d in self._docs.items()
            }
        else:
            docs_out = self._docs
        state = {
            "docs": docs_out,
            "kv": self._kv,
            "cache": list(self._cache.items()),
            "tables": self._tables,
            "views": self._views,
        }
        raw_json = json.dumps(state, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        compressed = zlib.compress(raw_json, level=1)
        if self._cipher is not None:
            header = _SNAP_MAGIC_ENC + bytes([self._cipher.cipher_id]) + self._cipher.salt
            return header + self._cipher.seal(compressed, aad=header)
        digest = hashlib.sha256(_SNAP_MAGIC_PLAIN + compressed).digest()
        return _SNAP_MAGIC_PLAIN + digest + compressed

    def _compact_locked(self) -> None:
        if self.path == ":memory:":
            return
        self._prune_expired_in_memory()
        blob = self._serialize_snapshot_blob()
        parent = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(prefix=".kerydb_", dir=parent)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

        if os.path.exists(self.wal_path):
            with _open_secure(self.wal_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, "wb") as f:
                if self.sync_wal:
                    f.flush()
                    os.fsync(f.fileno())
        self._wal_ops = 0
        self._wal_seq = 0
        self._wal_offset = 0
        self._snap_sig = self._stat_sig(self.path)

    def compact(self) -> None:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            self._compact_locked()

    def rekey(self, new_passphrase: Optional[str], *, cipher: Optional[str] = None) -> None:
        """Rotate passphrase/cipher (re-encrypts snapshot AND any paged cold blobs)."""
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            # Hydrate any paged blobs under the old cipher before switching keys
            paged_texts: Dict[str, str] = {}
            for did, doc in self._docs.items():
                if "_blob" in doc:
                    paged_texts[did] = self._read_blob_locked(doc["_blob"])

            if new_passphrase is None:
                self._passphrase = None
                self._cipher = None
            else:
                mode = cipher if cipher is not None else self._cipher_mode
                self._cipher_mode = mode
                self._passphrase = new_passphrase
                self._cipher = _build_cipher(new_passphrase, os.urandom(_SALT_LEN), mode)

            # Rewrite cold blobs cleanly under the new cipher
            if self.path != ":memory:" and (paged_texts or os.path.exists(self.blob_path)):
                self._blob_lru.clear()
                with _open_secure(self.blob_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, "wb"):
                    pass
                for did, txt in paged_texts.items():
                    self._docs[did]["_blob"] = self._write_blob_locked(txt)
            if self.path != ":memory:":
                self._compact_locked()

    def backup_to(self, dest_path: str) -> None:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            dest = os.path.expanduser(dest_path)
            _reject_symlink(dest)
            os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
            blob = self._serialize_snapshot_blob(inline_blobs=True)
            fd, tmp = tempfile.mkstemp(prefix=".kerydb_bak_", dir=os.path.dirname(os.path.abspath(dest)))
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(blob)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, dest)
            except Exception:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise

    def verify(self) -> bool:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            if self.path == ":memory:":
                return True
            if os.path.exists(self.path):
                with open(self.path, "rb") as f:
                    raw = f.read()
                magic = raw[:4]
                if magic == _SNAP_MAGIC_ENC:
                    if self._cipher is None:
                        raise KeryDBSecurityError("Cannot verify encrypted snapshot without cipher")
                    header = raw[: 5 + _SALT_LEN]
                    self._cipher.open(raw[5 + _SALT_LEN :], aad=header)
                elif magic in (_SNAP_MAGIC_PLAIN, _SNAP_MAGIC_PLAIN_V2):
                    digest, compressed = raw[4 : 4 + _TAG_LEN_STDLIB], raw[4 + _TAG_LEN_STDLIB :]
                    if not hmac.compare_digest(digest, hashlib.sha256(magic + compressed).digest()):
                        raise KeryDBSecurityError("Snapshot SHA-256 verification failed")
                else:
                    raise KeryDBSecurityError("Invalid snapshot magic")
            if os.path.exists(self.wal_path):
                with open(self.wal_path, "rb") as f:
                    data = f.read()
                pos, seq = 0, 0
                while pos < len(data):
                    if pos + _WAL_HDR.size > len(data):
                        raise KeryDBSecurityError("Truncated WAL header")
                    flen, flags = _WAL_HDR.unpack_from(data, pos)
                    end = pos + _WAL_HDR.size + flen
                    if end > len(data):
                        raise KeryDBSecurityError(f"Truncated WAL frame at seq {seq}")
                    body = data[pos + _WAL_HDR.size : end]
                    if flags in (_CIPHER_STDLIB, _CIPHER_AESGCM):
                        if self._cipher is None or self._cipher.cipher_id != flags:
                            raise KeryDBSecurityError("WAL cipher mismatch")
                        self._cipher.open(body, aad=self._wal_aad(seq, flags))
                    elif flags == 0:
                        digest, payload = body[:_TAG_LEN_STDLIB], body[_TAG_LEN_STDLIB:]
                        if not hmac.compare_digest(digest, hashlib.sha256(self._wal_aad(seq, 0) + payload).digest()):
                            raise KeryDBSecurityError(f"Corrupted WAL frame at seq {seq}")
                    else:
                        raise KeryDBSecurityError(f"Unknown WAL flag {flags}")
                    pos = end
                    seq += 1
            for doc in self._docs.values():
                if "_blob" in doc:
                    self._read_blob_locked(doc["_blob"])
            return True

    # ------------------------------------------------------------------
    # Indexing & State Application
    # ------------------------------------------------------------------

    def _rebuild_all_indexes(self) -> None:
        self._index.clear()
        self._ns_index.clear()
        for doc_id, doc in self._docs.items():
            idx_text = doc.get("_idx_text")
            if idx_text is None:
                text = self._read_blob_locked(doc["_blob"]) if "_blob" in doc else (doc.get("text") or "")
                idx_text = self._doc_index_text(doc, text)
            self._index.upsert(doc_id, idx_text)
            self._ns_index.setdefault(doc["ns"], set()).add(doc_id)

        self._sql_indexes.clear()
        for tname in self._tables:
            self._rebuild_sql_table_indexes(tname)

    def _rebuild_sql_table_indexes(self, tname: str) -> None:
        tbl = self._tables[tname]
        idx_map: Dict[Tuple[str, ...], Dict[Any, List[int]]] = {}
        col_tuples: Set[Tuple[str, ...]] = set()
        for raw_cols in tbl.get("indexes", {}).values():
            col_tuples.add((raw_cols,) if isinstance(raw_cols, str) else tuple(raw_cols))
        for col in tbl["columns"]:
            if col["primary_key"] or col["unique"]:
                col_tuples.add((col["name"],))
        for ctup in col_tuples:
            bucket: Dict[Any, List[int]] = {}
            if len(ctup) == 1:
                c0 = ctup[0]
                for ridx, row in enumerate(tbl["rows"]):
                    v = row.get(c0)
                    if v is not None:
                        bucket.setdefault(v, []).append(ridx)
            else:
                for ridx, row in enumerate(tbl["rows"]):
                    key = tuple(row.get(c) for c in ctup)
                    if all(v is not None for v in key):
                        bucket.setdefault(key, []).append(ridx)
            idx_map[ctup] = bucket
        self._sql_indexes[tname] = idx_map

    @staticmethod
    def _doc_index_text(doc: Dict[str, Any], text_override: Optional[str] = None) -> str:
        tags = " ".join(doc.get("tags") or ())
        title = doc.get("title") or ""
        text = text_override if text_override is not None else (doc.get("text") or "")
        return f"{title} {text} {tags}".strip()

    def _record_and_apply_locked(self, op: Dict[str, Any]) -> None:
        if self._tx_buffer is not None:
            self._apply_op(op, index=True)
            self._tx_buffer.append(op)
        else:
            payload = self._encode_op_checked(op)
            self._apply_op(op, index=True)
            self._append_wal_locked(op, payload=payload)

    def _apply_op(self, op: Dict[str, Any], *, index: bool) -> None:
        kind = op.get("op")
        if kind == "batch":
            for sub in op.get("ops", ()):
                self._apply_op(sub, index=index)
        elif kind == "doc_put":
            doc = op["doc"]
            doc_id = doc["id"]
            old = self._docs.get(doc_id)
            if old is not None and old["ns"] != doc["ns"]:
                b = self._ns_index.get(old["ns"])
                if b is not None:
                    b.discard(doc_id)
            self._docs[doc_id] = doc
            if index:
                text = self._read_blob_locked(doc["_blob"]) if "_blob" in doc else (doc.get("text") or "")
                self._index.upsert(doc_id, self._doc_index_text(doc, text))
                self._ns_index.setdefault(doc["ns"], set()).add(doc_id)
        elif kind == "doc_del":
            doc_id = op["id"]
            old = self._docs.pop(doc_id, None)
            if index:
                self._index.remove(doc_id)
                if old is not None:
                    b = self._ns_index.get(old["ns"])
                    if b is not None:
                        b.discard(doc_id)
        elif kind == "kv_set":
            self._kv[op["k"]] = op["v"]
        elif kind == "kv_del":
            self._kv.pop(op["k"], None)
        elif kind == "cache_set":
            key = op["k"]
            self._cache[key] = {"v": op["v"], "exp": op["exp"]}
            self._cache.move_to_end(key)
            while len(self._cache) > self.max_cache_items:
                self._cache.popitem(last=False)
        elif kind == "cache_del":
            self._cache.pop(op["k"], None)
        elif kind == "sql_table_set":
            tname = op["table"]
            self._tables[tname] = op["data"]
            self._sql_plan_cache.clear()
            if index:
                self._rebuild_sql_table_indexes(tname)
        elif kind == "sql_table_del":
            tname = op["table"]
            self._tables.pop(tname, None)
            self._sql_plan_cache.clear()
            self._sql_indexes.pop(tname, None)
        elif kind == "sql_row_ins":
            tname = op["table"]
            row = op["row"]
            tbl = self._tables[tname]
            ridx = len(tbl["rows"])
            tbl["rows"].append(row)
            if index and tname in self._sql_indexes:
                for ctup, bucket in self._sql_indexes[tname].items():
                    if len(ctup) == 1:
                        v = row.get(ctup[0])
                        if v is not None:
                            bucket.setdefault(v, []).append(ridx)
                    else:
                        key = tuple(row.get(c) for c in ctup)
                        if all(v is not None for v in key):
                            bucket.setdefault(key, []).append(ridx)
        elif kind == "sql_view_set":
            self._views[op["name"]] = op["sql"]
        elif kind == "sql_view_del":
            self._views.pop(op["name"], None)

    # ------------------------------------------------------------------
    # Atomic Multi-Process Serializable Transactions
    # ------------------------------------------------------------------

    @contextmanager
    def transaction(self) -> Generator["KeryDB", None, None]:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            if self._tx_buffer is not None:
                raise KeryDBError("Nested transactions are not supported")
            self._tx_snapshot = (
                copy.deepcopy(self._docs),
                copy.deepcopy(self._kv),
                copy.deepcopy(self._cache),
                copy.deepcopy(self._tables),
                copy.deepcopy(self._views),
            )
            self._tx_buffer = []
            try:
                yield self
                ops = self._tx_buffer
                if ops:
                    batch_op = {"op": "batch", "ops": ops}
                    payload = self._encode_op_checked(batch_op)
                    self._append_wal_locked(batch_op, payload=payload)
                self._tx_buffer = None
                self._tx_snapshot = None
            except Exception:
                self._rollback_internal()
                raise

    def _rollback_internal(self) -> None:
        if self._tx_snapshot is not None:
            self._docs, self._kv, self._cache, self._tables, self._views = self._tx_snapshot
            self._rebuild_all_indexes()
        self._tx_buffer = None
        self._tx_snapshot = None

    # ------------------------------------------------------------------
    # Document Vault + BM25 Search + Cold Paging
    # ------------------------------------------------------------------

    def put_doc(
        self,
        namespace: str,
        text: str,
        *,
        doc_id: Optional[str] = None,
        title: str = "",
        tags: Optional[Iterable[str]] = None,
        meta: Optional[Dict[str, Any]] = None,
        ttl: Optional[float] = None,
    ) -> str:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            ns = str(namespace)
            if not _NS_RE.match(ns):
                raise KeryDBError(f"Invalid namespace: {namespace!r}")
            now = time.time()
            did = str(doc_id) if doc_id else f"{ns}:{uuid.uuid4().hex[:12]}"
            existing = self._docs.get(did)
            created_at = existing["created_at"] if existing else now
            exp = (now + float(ttl)) if ttl is not None else None
            text_str = str(text)
            doc: Dict[str, Any] = {
                "id": did,
                "ns": ns,
                "title": str(title),
                "tags": sorted({str(t).strip().lower() for t in (tags or ()) if str(t).strip()}),
                "meta": dict(meta) if meta else {},
                "created_at": created_at,
                "updated_at": now,
                "exp": exp,
            }
            if self.path != ":memory:" and len(text_str.encode("utf-8")) > self.inline_blob_threshold:
                doc["_blob"] = self._write_blob_locked(text_str)
                doc["text"] = ""
            else:
                doc["text"] = text_str
            self._record_and_apply_locked({"op": "doc_put", "doc": doc})
            return did

    def put_docs_many(
        self,
        namespace: str,
        items: Iterable[Dict[str, Any]],
    ) -> List[str]:
        """High-speed bulk document insert (single lock, single WAL batch frame)."""
        ns = str(namespace)
        if not _NS_RE.match(ns):
            raise KeryDBError(f"Invalid namespace: {namespace!r}")
        now = time.time()
        ids: List[str] = []
        with self.transaction():
            for item in items:
                did = str(item["doc_id"]) if item.get("doc_id") else f"{ns}:{uuid.uuid4().hex[:12]}"
                existing = self._docs.get(did)
                created_at = existing["created_at"] if existing else now
                ttl = item.get("ttl")
                exp = (now + float(ttl)) if ttl is not None else None
                text_str = str(item.get("text", ""))
                tags = item.get("tags")
                doc: Dict[str, Any] = {
                    "id": did,
                    "ns": ns,
                    "title": str(item.get("title", "")),
                    "tags": sorted({str(t).strip().lower() for t in tags if str(t).strip()}) if tags else [],
                    "meta": dict(item["meta"]) if item.get("meta") else {},
                    "created_at": created_at,
                    "updated_at": now,
                    "exp": exp,
                }
                if self.path != ":memory:" and len(text_str.encode("utf-8")) > self.inline_blob_threshold:
                    doc["_blob"] = self._write_blob_locked(text_str)
                    doc["text"] = ""
                else:
                    doc["text"] = text_str
                self._record_and_apply_locked({"op": "doc_put", "doc": doc})
                ids.append(did)
        return ids

    def _is_doc_expired(self, doc: Dict[str, Any], now: float) -> bool:
        exp = doc.get("exp")
        return exp is not None and now > exp

    def get_doc(self, doc_id: str) -> Optional[Dict[str, Any]]:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            doc = self._docs.get(doc_id)
            if doc is None or self._is_doc_expired(doc, time.time()):
                return None
            return self._hydrate_doc_locked(doc)

    def delete_doc(self, doc_id: str) -> bool:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            if doc_id not in self._docs:
                return False
            self._record_and_apply_locked({"op": "doc_del", "id": doc_id})
            return True

    @staticmethod
    def _matches_where(doc: Dict[str, Any], where: Optional[Dict[str, Any]]) -> bool:
        if not where:
            return True
        meta = doc.get("meta") or {}
        return all(meta.get(k) == v for k, v in where.items())

    def list_docs(
        self,
        namespace: Optional[str] = None,
        *,
        tag: Optional[str] = None,
        where: Optional[Dict[str, Any]] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            now = time.time()
            norm_tag = tag.strip().lower() if tag else None
            pool = (
                [self._docs[did] for did in self._ns_index.get(namespace, ()) if did in self._docs]
                if namespace is not None else list(self._docs.values())
            )
            items = [
                d for d in pool
                if not self._is_doc_expired(d, now)
                and (norm_tag is None or norm_tag in d["tags"])
                and self._matches_where(d, where)
            ]
            top = heapq.nlargest(limit, items, key=lambda d: d["updated_at"])
            return [self._hydrate_doc_locked(d) for d in top]

    def search(
        self,
        query: str,
        *,
        namespace: Optional[str] = None,
        tags: Optional[Iterable[str]] = None,
        where: Optional[Dict[str, Any]] = None,
        limit: int = 8,
        recency_boost: float = 0.05,
    ) -> List[Dict[str, Any]]:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            req_tags = {t.strip().lower() for t in (tags or ()) if t.strip()} if tags else None
            raw_scores = self._index.score_query(query)
            if not raw_scores:
                return []
            now = time.time()
            docs = self._docs
            allowed_ids = self._ns_index.get(namespace) if namespace is not None else None
            if namespace is not None and not allowed_ids:
                return []

            candidates: List[Tuple[float, str]] = []
            for doc_id, bm25 in raw_scores.items():
                if allowed_ids is not None and doc_id not in allowed_ids:
                    continue
                doc = docs.get(doc_id)
                if doc is None or self._is_doc_expired(doc, now):
                    continue
                if req_tags and not req_tags.issubset(doc["tags"]):
                    continue
                if where and not self._matches_where(doc, where):
                    continue
                score = bm25 + (recency_boost / (1.0 + max(0.0, (now - doc["updated_at"]) / 86400.0))) if recency_boost else bm25
                candidates.append((score, doc_id))

            top = heapq.nlargest(limit, candidates, key=lambda x: x[0])
            results: List[Dict[str, Any]] = []
            for score, doc_id in top:
                item = self._hydrate_doc_locked(docs[doc_id])
                item["score"] = round(score, 4)
                results.append(item)
            return results

    # ------------------------------------------------------------------
    # Key-Value Store & O(1) 0-Token Reply Cache
    # ------------------------------------------------------------------

    def kv_set(self, key: str, value: Any) -> None:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            self._record_and_apply_locked({"op": "kv_set", "k": str(key), "v": value})

    def kv_get(self, key: str, default: Any = None) -> Any:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            val = self._kv.get(key, default)
            return val if isinstance(val, (str, int, float, bool, type(None))) else copy.deepcopy(val)

    def kv_delete(self, key: str) -> bool:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            if key not in self._kv:
                return False
            self._record_and_apply_locked({"op": "kv_del", "k": str(key)})
            return True

    @staticmethod
    def _norm_cache_key(key: str) -> str:
        return " ".join(key.strip().lower().split())

    def cache_set(self, key: str, value: Any, ttl: Optional[float] = 3600.0) -> None:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            nk = self._norm_cache_key(key)
            exp = (time.time() + float(ttl)) if ttl is not None else None
            self._record_and_apply_locked({"op": "cache_set", "k": nk, "v": value, "exp": exp})

    def cache_get(self, key: str) -> Optional[Any]:
        if not self.multi_process:
            with self._rlock:
                self._ensure_open()
                nk = self._norm_cache_key(key)
                entry = self._cache.get(nk)
                if entry is None:
                    return None
                exp = entry.get("exp")
                if exp is not None and time.time() > exp:
                    return None
                self._cache.move_to_end(nk)
                val = entry["v"]
                return val if isinstance(val, (str, int, float, bool)) else copy.deepcopy(val)
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            nk = self._norm_cache_key(key)
            entry = self._cache.get(nk)
            if entry is None:
                return None
            exp = entry.get("exp")
            if exp is not None and time.time() > exp:
                return None
            self._cache.move_to_end(nk)
            val = entry["v"]
            return val if isinstance(val, (str, int, float, bool)) else copy.deepcopy(val)

    def cache_delete(self, key: str) -> bool:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            nk = self._norm_cache_key(key)
            if nk not in self._cache:
                return False
            self._record_and_apply_locked({"op": "cache_del", "k": nk})
            return True

    def _prune_expired_in_memory(self) -> int:
        now = time.time()
        exp_cache = [k for k, v in self._cache.items() if v.get("exp") is not None and now > v["exp"]]
        for k in exp_cache:
            self._cache.pop(k, None)
        exp_docs = [did for did, d in self._docs.items() if self._is_doc_expired(d, now)]
        for did in exp_docs:
            old = self._docs.pop(did, None)
            self._index.remove(did)
            if old is not None:
                b = self._ns_index.get(old["ns"])
                if b is not None:
                    b.discard(did)
        return len(exp_cache) + len(exp_docs)

    def prune(self) -> int:
        with self._file_lock(exclusive=True):
            self._sync_from_disk_locked()
            return self._prune_expired_in_memory()

    # ------------------------------------------------------------------
    # Built-in Relational SQL Engine (Indexes, FKs, JOINs, GROUP BY)
    # ------------------------------------------------------------------

    _FAST_SEL_RE = re.compile(
        r"^SELECT\s+(DISTINCT\s+)?([A-Za-z0-9_*,\s]+?)\s+FROM\s+([A-Za-z_][A-Za-z0-9_]*)\s+WHERE\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\?(?:\s+AND\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\?)?$",
        flags=re.I,
    )

    def _compile_fast_select(self, raw_q: str) -> Optional[Tuple[Any, ...]]:
        if raw_q in self._sql_plan_cache:
            return self._sql_plan_cache[raw_q]
        m = self._FAST_SEL_RE.fullmatch(raw_q)
        if not m:
            self._sql_plan_cache[raw_q] = None
            return None
        distinct = bool(m.group(1))
        raw_cols = m.group(2).strip()
        tname = m.group(3)
        c1, c2 = m.group(4), m.group(5)
        ctup = (c1, c2) if c2 else (c1,)
        cols = None if raw_cols == "*" else tuple(c.strip() for c in raw_cols.split(","))
        plan = ("fast_sel", distinct, cols, tname, ctup)
        if len(self._sql_plan_cache) > 512:
            self._sql_plan_cache.clear()
        self._sql_plan_cache[raw_q] = plan
        return plan

    def sql(self, query: str, params: Sequence[Any] = ()) -> List[Tuple[Any, ...]]:
        """Execute relational SQL on the encrypted, crash-safe KeryDB store."""
        raw_q = query.strip().rstrip(";").strip()
        if not raw_q:
            return []

        # Ultra-fast compiled prepared-plan path for indexed SELECT ... WHERE col = ? [AND col2 = ?]
        if params:
            plan = self._compile_fast_select(raw_q)
            if plan is not None:
                _, distinct, cols, tname, ctup = plan
                if tname in self._tables and len(params) == len(ctup):
                    if not self.multi_process:
                        with self._rlock:
                            self._ensure_open()
                            tbl = self._tables[tname]
                            valid_cols = {c["name"] for c in tbl["columns"]}
                            pcols = cols if cols is not None else tuple(c["name"] for c in tbl["columns"])
                            if cols is not None and any(c not in valid_cols for c in pcols):
                                raise KeryDBError(f"Unknown column in SELECT: {pcols}")
                            idx_bucket = self._sql_indexes.get(tname, {}).get(ctup)
                            if idx_bucket is not None:
                                ridxs = idx_bucket.get(params[0] if len(ctup) == 1 else tuple(params))
                                if not ridxs:
                                    return []
                                trows = tbl["rows"]
                                out = [(trows[i][pcols[0]],) for i in ridxs] if len(pcols) == 1 else [tuple(trows[i][c] for c in pcols) for i in ridxs]
                                return list(dict.fromkeys(out)) if distinct else out
                    else:
                        with self._file_lock(exclusive=False):
                            self._sync_from_disk_locked()
                            tbl = self._tables.get(tname)
                            if tbl is not None:
                                valid_cols = {c["name"] for c in tbl["columns"]}
                                pcols = cols if cols is not None else tuple(c["name"] for c in tbl["columns"])
                                if cols is not None and any(c not in valid_cols for c in pcols):
                                    raise KeryDBError(f"Unknown column in SELECT: {pcols}")
                                idx_bucket = self._sql_indexes.get(tname, {}).get(ctup)
                                if idx_bucket is not None:
                                    ridxs = idx_bucket.get(params[0] if len(ctup) == 1 else tuple(params))
                                    if not ridxs:
                                        return []
                                    trows = tbl["rows"]
                                    out = [(trows[i][pcols[0]],) for i in ridxs] if len(pcols) == 1 else [tuple(trows[i][c] for c in pcols) for i in ridxs]
                                    return list(dict.fromkeys(out)) if distinct else out

        stmt = _sql_bind_params(raw_q, params)
        upper = stmt.upper()
        is_read = upper.startswith("SELECT") or upper.startswith("WITH ")
        with self._file_lock(exclusive=not is_read):
            self._sync_from_disk_locked()
            if upper.startswith("WITH "):
                return self._sql_with_cte(stmt)
            if upper.startswith("SELECT"):
                return self._sql_select(stmt)
            if upper.startswith("CREATE TABLE"):
                return self._sql_create_table(stmt)
            if upper.startswith("ALTER TABLE"):
                return self._sql_alter_table(stmt)
            if upper.startswith("CREATE VIEW"):
                return self._sql_create_view(stmt)
            if upper.startswith("DROP VIEW"):
                return self._sql_drop_view(stmt)
            if upper.startswith("CREATE INDEX") or upper.startswith("CREATE UNIQUE INDEX"):
                return self._sql_create_index(stmt)
            if upper.startswith("DROP TABLE"):
                return self._sql_drop_table(stmt)
            if upper.startswith("INSERT INTO"):
                return self._sql_insert(stmt)
            if upper.startswith("UPDATE"):
                return self._sql_update(stmt)
            if upper.startswith("DELETE FROM"):
                return self._sql_delete(stmt)
            raise KeryDBError(f"Unsupported SQL statement: {stmt!r}")

    def _sql_require_table(self, name: str) -> Dict[str, Any]:
        if name not in self._tables:
            raise KeryDBError(f"Table does not exist: {name}")
        return self._tables[name]

    def _sql_check_constraints(self, tname: str, tbl: Dict[str, Any], row: Dict[str, Any], skip_idx: int = -1) -> None:
        idx_map = self._sql_indexes.get(tname, {})
        for col in tbl["columns"]:
            cname = col["name"]
            val = row[cname]
            if (col["not_null"] or col["primary_key"]) and val is None:
                raise KeryDBError(f"NOT NULL constraint failed: {tname}.{cname}")
            if (col["primary_key"] or col["unique"]) and val is not None:
                if (cname,) in idx_map and skip_idx == -1:
                    if val in idx_map[(cname,)]:
                        kind = "PRIMARY KEY" if col["primary_key"] else "UNIQUE"
                        raise KeryDBError(f"{kind} constraint failed: {tname}.{cname}={val!r}")
                else:
                    for i, existing in enumerate(tbl["rows"]):
                        if i != skip_idx and existing[cname] == val:
                            kind = "PRIMARY KEY" if col["primary_key"] else "UNIQUE"
                            raise KeryDBError(f"{kind} constraint failed: {tname}.{cname}={val!r}")
            fk = col.get("fk")
            if fk and val is not None:
                ptbl = self._sql_require_table(fk["table"])
                pcol = fk["column"]
                pidx = self._sql_indexes.get(fk["table"], {}).get((pcol,))
                exists = (val in pidx) if pidx is not None else any(r[pcol] == val for r in ptbl["rows"])
                if not exists:
                    raise KeryDBError(f"FOREIGN KEY constraint failed: {tname}.{cname}={val!r} -> {fk['table']}.{pcol}")

    def _sql_create_table(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(
            r"CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\((.+)\)",
            stmt,
            flags=re.I | re.S,
        )
        if not m:
            raise KeryDBError(f"Invalid CREATE TABLE: {stmt!r}")
        if_not_exists, tname, body = bool(m.group(1)), m.group(2), m.group(3)
        if tname in self._tables:
            if if_not_exists:
                return []
            raise KeryDBError(f"Table already exists: {tname}")

        cols: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for raw_col in _sql_split_csv(body):
            toks = raw_col.split()
            if len(toks) < 2 or not _IDENT_RE.match(toks[0]):
                raise KeryDBError(f"Invalid column definition: {raw_col!r}")
            cname, ctype = toks[0], toks[1].upper()
            if cname in seen or ctype not in _SUPPORTED_SQL_TYPES:
                raise KeryDBError(f"Invalid or duplicate column: {raw_col!r}")
            rest = " ".join(toks[2:])
            up_rest = rest.upper()
            fk = None
            m_fk = re.search(
                r"REFERENCES\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)(?:\s+ON\s+DELETE\s+(CASCADE|RESTRICT))?",
                rest,
                flags=re.I,
            )
            if m_fk:
                fk = {
                    "table": m_fk.group(1),
                    "column": m_fk.group(2),
                    "on_delete": (m_fk.group(3) or "RESTRICT").upper(),
                }
            cols.append({
                "name": cname,
                "type": ctype,
                "primary_key": "PRIMARY KEY" in up_rest,
                "not_null": "NOT NULL" in up_rest,
                "unique": "UNIQUE" in up_rest,
                "fk": fk,
            })
            seen.add(cname)

        table_data = {"columns": cols, "indexes": {}, "rows": []}
        self._record_and_apply_locked({"op": "sql_table_set", "table": tname, "data": table_data})
        return []

    def _sql_create_index(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(
            r"CREATE\s+(UNIQUE\s+)?INDEX\s+(IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)\s+ON\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)",
            stmt,
            flags=re.I,
        )
        if not m:
            raise KeryDBError(f"Invalid CREATE INDEX: {stmt!r}")
        _, if_ne, iname, tname, raw_cols = m.groups()
        tbl = copy.deepcopy(self._sql_require_table(tname))
        valid_cols = {c["name"] for c in tbl["columns"]}
        cols = [c.strip() for c in _sql_split_csv(raw_cols)]
        if not cols or any(c not in valid_cols for c in cols):
            raise KeryDBError(f"Unknown column in index: {tname}({raw_cols})")
        if iname in tbl["indexes"] and not if_ne:
            raise KeryDBError(f"Index already exists: {iname}")
        tbl["indexes"][iname] = cols[0] if len(cols) == 1 else cols
        self._record_and_apply_locked({"op": "sql_table_set", "table": tname, "data": tbl})
        return []

    def _sql_alter_table(self, stmt: str) -> List[Tuple[Any, ...]]:
        m_add = re.fullmatch(
            r"ALTER\s+TABLE\s+([A-Za-z_][A-Za-z0-9_]*)\s+ADD\s+COLUMN\s+([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z]+)",
            stmt,
            flags=re.I,
        )
        if m_add:
            tname, cname, ctype = m_add.group(1), m_add.group(2), m_add.group(3).upper()
            if ctype not in _SUPPORTED_SQL_TYPES:
                raise KeryDBError(f"Unsupported column type: {ctype}")
            tbl = copy.deepcopy(self._sql_require_table(tname))
            if any(c["name"] == cname for c in tbl["columns"]):
                raise KeryDBError(f"Column already exists: {tname}.{cname}")
            tbl["columns"].append({"name": cname, "type": ctype, "primary_key": False, "not_null": False, "unique": False, "fk": None})
            for r in tbl["rows"]:
                r[cname] = None
            self._record_and_apply_locked({"op": "sql_table_set", "table": tname, "data": tbl})
            return []

        m_drop = re.fullmatch(
            r"ALTER\s+TABLE\s+([A-Za-z_][A-Za-z0-9_]*)\s+DROP\s+COLUMN\s+([A-Za-z_][A-Za-z0-9_]*)",
            stmt,
            flags=re.I,
        )
        if m_drop:
            tname, cname = m_drop.group(1), m_drop.group(2)
            tbl = copy.deepcopy(self._sql_require_table(tname))
            if not any(c["name"] == cname for c in tbl["columns"]):
                raise KeryDBError(f"Column does not exist: {tname}.{cname}")
            tbl["columns"] = [c for c in tbl["columns"] if c["name"] != cname]
            for r in tbl["rows"]:
                r.pop(cname, None)
            self._record_and_apply_locked({"op": "sql_table_set", "table": tname, "data": tbl})
            return []
        raise KeryDBError(f"Invalid ALTER TABLE: {stmt!r}")

    def _sql_create_view(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(
            r"CREATE\s+VIEW\s+(IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)\s+AS\s+(SELECT\s+.+)",
            stmt,
            flags=re.I | re.S,
        )
        if not m:
            raise KeryDBError(f"Invalid CREATE VIEW: {stmt!r}")
        if m.group(2) in self._views and not m.group(1):
            raise KeryDBError(f"View already exists: {m.group(2)}")
        self._record_and_apply_locked({"op": "sql_view_set", "name": m.group(2), "sql": m.group(3).strip()})
        return []

    def _sql_drop_view(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(r"DROP\s+VIEW\s+(IF\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)", stmt, flags=re.I)
        if not m:
            raise KeryDBError(f"Invalid DROP VIEW: {stmt!r}")
        if m.group(2) not in self._views:
            if m.group(1):
                return []
            raise KeryDBError(f"View does not exist: {m.group(2)}")
        self._record_and_apply_locked({"op": "sql_view_del", "name": m.group(2)})
        return []

    def _sql_with_cte(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(
            r"WITH\s+([A-Za-z_][A-Za-z0-9_]*)\s+AS\s*\((SELECT\s+.+?)\)\s+(SELECT\s+.+)",
            stmt,
            flags=re.I | re.S,
        )
        if not m:
            raise KeryDBError(f"Invalid WITH CTE: {stmt!r}")
        cte_name, cte_sql, main_sql = m.group(1), m.group(2).strip(), m.group(3).strip()
        rows, col_names = self._sql_select_with_headers(cte_sql)
        temp_tbl = {
            "columns": [{"name": c, "type": "TEXT", "primary_key": False, "not_null": False, "unique": False, "fk": None} for c in col_names],
            "indexes": {},
            "rows": [dict(zip(col_names, r)) for r in rows],
        }
        prev = self._tables.get(cte_name)
        self._tables[cte_name] = temp_tbl
        try:
            return self._sql_select(main_sql)
        finally:
            if prev is None:
                self._tables.pop(cte_name, None)
            else:
                self._tables[cte_name] = prev

    def _sql_drop_table(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(r"DROP\s+TABLE\s+(IF\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)", stmt, flags=re.I)
        if not m:
            raise KeryDBError(f"Invalid DROP TABLE: {stmt!r}")
        if m.group(2) not in self._tables:
            if m.group(1):
                return []
            raise KeryDBError(f"Table does not exist: {m.group(2)}")
        self._record_and_apply_locked({"op": "sql_table_del", "table": m.group(2)})
        return []

    def sql_many(self, query: str, seq_of_params: Iterable[Sequence[Any]]) -> int:
        """High-speed bulk parameterized SQL (compiled fast-path for INSERT INTO ... VALUES (?, ...))."""
        raw_q = query.strip().rstrip(";").strip()
        m = re.fullmatch(
            r"INSERT\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]+)\))?\s*VALUES\s*\(([^)]+)\)",
            raw_q,
            flags=re.I | re.S,
        )
        if m:
            tname, raw_cols, raw_placeholders = m.groups()
            ph = [p.strip() for p in raw_placeholders.split(",")]
            if all(p == "?" for p in ph):
                count = 0
                with self.transaction():
                    tbl = self._sql_require_table(tname)
                    col_defs = tbl["columns"]
                    col_map = {c["name"]: c for c in col_defs}
                    target_cols = [c.strip() for c in _sql_split_csv(raw_cols)] if raw_cols else [c["name"] for c in col_defs]
                    if len(ph) != len(target_cols):
                        raise KeryDBError("Placeholder count does not match column count")
                    for c in target_cols:
                        if c not in col_map:
                            raise KeryDBError(f"Unknown column in INSERT: {c}")
                    col_types = [col_map[c]["type"] for c in target_cols]
                    has_constraints = any(c["primary_key"] or c["unique"] or c["not_null"] or c.get("fk") for c in col_defs)
                    all_cols = [c["name"] for c in col_defs]
                    idx_map = self._sql_indexes.get(tname, {})
                    trows = tbl["rows"]
                    tx_buf = self._tx_buffer
                    for params in seq_of_params:
                        if len(params) != len(target_cols):
                            raise KeryDBError("Parameter count mismatch in sql_many")
                        row = {c: None for c in all_cols}
                        for cname, ctype, val in zip(target_cols, col_types, params):
                            row[cname] = _sql_coerce(val, ctype)
                        if has_constraints:
                            self._sql_check_constraints(tname, tbl, row)
                        ridx = len(trows)
                        trows.append(row)
                        for ctup, bucket in idx_map.items():
                            if len(ctup) == 1:
                                v = row.get(ctup[0])
                                if v is not None:
                                    bucket.setdefault(v, []).append(ridx)
                            else:
                                key = tuple(row.get(c) for c in ctup)
                                if all(v is not None for v in key):
                                    bucket.setdefault(key, []).append(ridx)
                        if tx_buf is not None:
                            tx_buf.append({"op": "sql_row_ins", "table": tname, "row": row})
                        count += 1
                return count
        # Fallback for non-INSERT statements
        count = 0
        with self.transaction():
            for params in seq_of_params:
                self.sql(raw_q, params)
                count += 1
        return count

    def _sql_insert(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(
            r"INSERT\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]+)\))?\s*VALUES\s*\((.+)\)",
            stmt,
            flags=re.I | re.S,
        )
        if not m:
            raise KeryDBError(f"Invalid INSERT: {stmt!r}")
        tname, raw_cols, raw_vals = m.groups()
        tbl = self._sql_require_table(tname)
        col_map = {c["name"]: c for c in tbl["columns"]}
        target_cols = [c.strip() for c in _sql_split_csv(raw_cols)] if raw_cols else [c["name"] for c in tbl["columns"]]
        values = [_sql_parse_lit(v) for v in _sql_split_csv(raw_vals)]
        if len(values) != len(target_cols):
            raise KeryDBError("Column count does not match value count")
        row = {c["name"]: None for c in tbl["columns"]}
        for cname, val in zip(target_cols, values):
            if cname not in col_map:
                raise KeryDBError(f"Unknown column: {cname}")
            row[cname] = _sql_coerce(val, col_map[cname]["type"])
        self._sql_check_constraints(tname, tbl, row)
        self._record_and_apply_locked({"op": "sql_row_ins", "table": tname, "row": row})
        return []

    def _sql_update(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(r"UPDATE\s+([A-Za-z_][A-Za-z0-9_]*)\s+SET\s+(.+?)(?:\s+WHERE\s+(.+))?", stmt, flags=re.I | re.S)
        if not m:
            raise KeryDBError(f"Invalid UPDATE: {stmt!r}")
        tname, set_clause, where_clause = m.groups()
        tbl = copy.deepcopy(self._sql_require_table(tname))
        col_map = {c["name"]: c for c in tbl["columns"]}
        assigns = []
        for item in _sql_split_csv(set_clause):
            if "=" not in item:
                raise KeryDBError(f"Invalid SET: {item!r}")
            cname, raw_val = item.split("=", 1)
            cname = cname.strip()
            if cname not in col_map:
                raise KeryDBError(f"Unknown column: {cname}")
            assigns.append((cname, _sql_coerce(_sql_parse_lit(raw_val), col_map[cname]["type"])))

        updated_idxs = []
        for i, row in enumerate(tbl["rows"]):
            if _sql_eval_where(row, where_clause):
                for cname, val in assigns:
                    row[cname] = val
                updated_idxs.append(i)
        for i in updated_idxs:
            self._sql_check_constraints(tname, tbl, tbl["rows"][i], skip_idx=i)
        self._record_and_apply_locked({"op": "sql_table_set", "table": tname, "data": tbl})
        return [(len(updated_idxs),)]

    def _sql_delete(self, stmt: str) -> List[Tuple[Any, ...]]:
        m = re.fullmatch(r"DELETE\s+FROM\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+WHERE\s+(.+))?", stmt, flags=re.I | re.S)
        if not m:
            raise KeryDBError(f"Invalid DELETE: {stmt!r}")
        tname, where_clause = m.groups()
        tbl = copy.deepcopy(self._sql_require_table(tname))
        deleted_rows = [r for r in tbl["rows"] if _sql_eval_where(r, where_clause)]
        kept_rows = [r for r in tbl["rows"] if not _sql_eval_where(r, where_clause)]
        if not deleted_rows:
            return [(0,)]

        # Enforce FOREIGN KEY RESTRICT / ON DELETE CASCADE across child tables
        cascade_updates: Dict[str, Dict[str, Any]] = {}
        for child_name, child_tbl in self._tables.items():
            if child_name == tname:
                continue
            for col in child_tbl["columns"]:
                fk = col.get("fk")
                if fk and fk["table"] == tname:
                    pcol = fk["column"]
                    del_vals = {r[pcol] for r in deleted_rows if r[pcol] is not None}
                    matching = [cr for cr in child_tbl["rows"] if cr[col["name"]] in del_vals]
                    if matching:
                        if fk["on_delete"] == "RESTRICT":
                            raise KeryDBError(
                                f"FOREIGN KEY RESTRICT: {child_name}.{col['name']} references deleted {tname}.{pcol}"
                            )
                        c_copy = cascade_updates.get(child_name) or copy.deepcopy(child_tbl)
                        c_copy["rows"] = [cr for cr in c_copy["rows"] if cr[col["name"]] not in del_vals]
                        cascade_updates[child_name] = c_copy

        tbl["rows"] = kept_rows
        ops = [{"op": "sql_table_set", "table": tname, "data": tbl}]
        for cname, cdata in cascade_updates.items():
            ops.append({"op": "sql_table_set", "table": cname, "data": cdata})
        self._record_and_apply_locked({"op": "batch", "ops": ops} if len(ops) > 1 else ops[0])
        return [(len(deleted_rows),)]

    def _sql_select(self, stmt: str) -> List[Tuple[Any, ...]]:
        rows, _ = self._sql_select_with_headers(stmt)
        return rows

    def _sql_resolve_table_or_view(self, name: str) -> Dict[str, Any]:
        if name in self._tables:
            return self._tables[name]
        if name in self._views:
            vrows, vcols = self._sql_select_with_headers(self._views[name])
            return {
                "columns": [{"name": c, "type": "TEXT", "primary_key": False, "not_null": False, "unique": False, "fk": None} for c in vcols],
                "indexes": {},
                "rows": [dict(zip(vcols, r)) for r in vrows],
            }
        raise KeryDBError(f"Table or view does not exist: {name}")

    def _sql_select_with_headers(self, stmt: str) -> Tuple[List[Tuple[Any, ...]], List[str]]:
        m = re.fullmatch(
            r"SELECT\s+(DISTINCT\s+)?(.+?)\s+FROM\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(?:AS\s+)?(?!INNER\b|LEFT\b|JOIN\b|WHERE\b|GROUP\b|HAVING\b|ORDER\b|LIMIT\b|OFFSET\b)([A-Za-z_][A-Za-z0-9_]*))?"
            r"(?:\s+(INNER|LEFT)?\s*JOIN\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(?:AS\s+)?(?!ON\b)([A-Za-z_][A-Za-z0-9_]*))?\s+ON\s+([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*([A-Za-z_][A-Za-z0-9_.]*))?"
            r"(?:\s+WHERE\s+(.+?))?"
            r"(?:\s+GROUP\s+BY\s+([A-Za-z_][A-Za-z0-9_.]*))?"
            r"(?:\s+HAVING\s+(.+?))?"
            r"(?:\s+ORDER\s+BY\s+([A-Za-z0-9_.*()]+)(?:\s+(ASC|DESC))?)?"
            r"(?:\s+LIMIT\s+(\d+))?"
            r"(?:\s+OFFSET\s+(\d+))?",
            stmt,
            flags=re.I | re.S,
        )
        if not m:
            raise KeryDBError(f"Invalid SELECT: {stmt!r}")
        (
            is_distinct, raw_cols, t1, a1, join_type, t2, a2, on_l, on_r,
            where_clause, group_col, having_clause, order_col, order_dir, limit_s, offset_s,
        ) = m.groups()

        tbl1 = self._sql_resolve_table_or_view(t1)
        p1 = a1 or t1

        # Fast index path for single-table equality WHERE col = literal
        rows: List[Dict[str, Any]] = []
        if not t2:
            used_index = False
            if where_clause:
                m_eq = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^ ]+|'[^']*')", where_clause.strip())
                if m_eq:
                    icol, raw_v = m_eq.group(1), m_eq.group(2)
                    idx_bucket = self._sql_indexes.get(t1, {}).get((icol,))
                    if idx_bucket is not None:
                        val = _sql_parse_lit(raw_v)
                        for ridx in idx_bucket.get(val, ()):
                            r = tbl1["rows"][ridx]
                            rows.append({**r, **{f"{p1}.{k}": v for k, v in r.items()}})
                        used_index = True
            if not used_index:
                for r in tbl1["rows"]:
                    if _sql_eval_where(r, where_clause):
                        rows.append({**r, **{f"{p1}.{k}": v for k, v in r.items()}})
        else:
            tbl2 = self._sql_resolve_table_or_view(t2)
            p2 = a2 or t2
            jtype = (join_type or "INNER").upper()
            lcol = on_l.split(".")[-1]
            rcol = on_r.split(".")[-1]

            # Zero-allocation streaming hash-join + aggregate fast path when no WHERE clause
            if not where_clause and group_col and jtype == "INNER":
                select_exprs_fast = [c.strip() for c in _sql_split_csv(raw_cols)]
                c1_set = {c["name"] for c in tbl1["columns"]}
                c2_set = {c["name"] for c in tbl2["columns"]}

                def _resolve_side(ref: str) -> Tuple[int, str]:
                    if "." in ref:
                        pref, col = ref.split(".", 1)
                        return (1, col) if pref == p1 else (2, col)
                    return (1, ref) if ref in c1_set else (2, ref)

                g_side, g_col = _resolve_side(group_col)
                if g_side == 1 and len(select_exprs_fast) <= 4:
                    # Parse aggregate specs once
                    specs = []
                    can_fast = True
                    for expr in select_exprs_fast:
                        m_agg = re.fullmatch(r"(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*([^)]+)\s*\)", expr, flags=re.I)
                        if m_agg:
                            fn, arg = m_agg.group(1).upper(), m_agg.group(2).strip()
                            if fn == "COUNT" and arg == "*":
                                specs.append(("COUNT*", 0, ""))
                            else:
                                s, col = _resolve_side(arg)
                                specs.append((fn, s, col))
                        else:
                            s, col = _resolve_side(expr)
                            if s != 1:
                                can_fast = False
                                break
                            specs.append(("COL", 1, col))
                    if can_fast:
                        # Build right-side index (reuse existing SQL index if available!)
                        r_rows = tbl2["rows"]
                        r_idx = self._sql_indexes.get(t2, {}).get((rcol,))
                        if r_idx is not None:
                            get_matches = lambda kv: [r_rows[i] for i in r_idx.get(kv, ())]
                        else:
                            r_hash_fast: Dict[Any, List[Dict[str, Any]]] = {}
                            for r2 in r_rows:
                                r_hash_fast.setdefault(r2.get(rcol), []).append(r2)
                            get_matches = lambda kv: r_hash_fast.get(kv, ())

                        # Stream-aggregate directly without allocating merged dicts!
                        acc: Dict[Any, List[Any]] = {}
                        for r1 in tbl1["rows"]:
                            matches = get_matches(r1.get(lcol))
                            if not matches:
                                continue
                            gk = r1[g_col]
                            st = acc.get(gk)
                            if st is None:
                                st = []
                                for fn, _, col in specs:
                                    if fn == "COL":
                                        st.append(r1[col])
                                    elif fn in ("COUNT*", "COUNT", "SUM"):
                                        st.append(0)
                                    elif fn == "AVG":
                                        st.append([0.0, 0])
                                    else:
                                        st.append(None)
                                acc[gk] = st
                            for r2 in matches:
                                for idx_s, (fn, side, col) in enumerate(specs):
                                    if fn == "COL":
                                        continue
                                    if fn == "COUNT*":
                                        st[idx_s] += 1
                                    else:
                                        v = r1[col] if side == 1 else r2[col]
                                        if v is None:
                                            continue
                                        if fn == "COUNT":
                                            st[idx_s] += 1
                                        elif fn == "SUM":
                                            st[idx_s] += v
                                        elif fn == "AVG":
                                            st[idx_s][0] += v
                                            st[idx_s][1] += 1
                                        elif fn == "MIN":
                                            if st[idx_s] is None or v < st[idx_s]:
                                                st[idx_s] = v
                                        elif fn == "MAX":
                                            if st[idx_s] is None or v > st[idx_s]:
                                                st[idx_s] = v

                        out_rows = []
                        for st in acc.values():
                            tup = tuple(
                                (st[i][0] / st[i][1] if st[i][1] else None) if specs[i][0] == "AVG" else st[i]
                                for i in range(len(specs))
                            )
                            out_rows.append(tup)
                        if having_clause:
                            hm = re.fullmatch(r"(.+?)\s*(=|!=|<>|<=|>=|<|>)\s*(.+)", having_clause.strip())
                            if not hm:
                                raise KeryDBError(f"Unsupported HAVING clause: {having_clause!r}")
                            h_expr, h_op, h_val = hm.group(1).strip(), hm.group(2), _sql_parse_lit(hm.group(3))
                            if h_expr not in select_exprs_fast:
                                raise KeryDBError(f"HAVING expression must appear in SELECT list: {h_expr!r}")
                            h_idx = select_exprs_fast.index(h_expr)
                            ops_fn = {"=": lambda a, b: a == b, "!=": lambda a, b: a != b, "<>": lambda a, b: a != b,
                                      "<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b}[h_op]
                            out_rows = [r for r in out_rows if r[h_idx] is not None and ops_fn(r[h_idx], h_val)]
                        if order_col:
                            rev = (order_dir or "ASC").upper() == "DESC"
                            oidx = select_exprs_fast.index(order_col) if order_col in select_exprs_fast else 0
                            out_rows.sort(key=lambda r: (r[oidx] is None, r[oidx]), reverse=rev)
                        if is_distinct:
                            out_rows = list(dict.fromkeys(out_rows))
                        if offset_s is not None:
                            out_rows = out_rows[int(offset_s):]
                        if limit_s is not None:
                            out_rows = out_rows[:int(limit_s)]
                        return out_rows, [e.split(".")[-1] for e in select_exprs_fast]

            # General hash join path (with WHERE or LEFT JOIN)
            r_hash: Dict[Any, List[Dict[str, Any]]] = {}
            for r2 in tbl2["rows"]:
                r_hash.setdefault(r2.get(rcol), []).append(r2)
            null_r2 = {c["name"]: None for c in tbl2["columns"]}
            for r1 in tbl1["rows"]:
                matches = r_hash.get(r1.get(lcol), [])
                if matches:
                    for r2 in matches:
                        combined = {f"{p1}.{k}": v for k, v in r1.items()}
                        combined.update({f"{p2}.{k}": v for k, v in r2.items()})
                        if _sql_eval_where(combined, where_clause):
                            rows.append(combined)
                elif jtype == "LEFT":
                    combined = {f"{p1}.{k}": v for k, v in r1.items()}
                    combined.update({f"{p2}.{k}": v for k, v in null_r2.items()})
                    if _sql_eval_where(combined, where_clause):
                        rows.append(combined)

        select_exprs = [c.strip() for c in _sql_split_csv(raw_cols)]
        has_agg = any(re.match(r"^(COUNT|SUM|AVG|MIN|MAX)\s*\(", e, flags=re.I) for e in select_exprs)

        if group_col or has_agg:
            groups: Dict[Any, List[Dict[str, Any]]] = {}
            if group_col:
                for r in rows:
                    gk = _sql_resolve_col(r, group_col)
                    groups.setdefault(gk, []).append(r)
            else:
                groups[None] = rows

            out_rows: List[Tuple[Any, ...]] = []
            for gk, grp in groups.items():
                tup = []
                for expr in select_exprs:
                    m_agg = re.fullmatch(r"(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*([^)]+)\s*\)", expr, flags=re.I)
                    if m_agg:
                        fn, arg = m_agg.group(1).upper(), m_agg.group(2).strip()
                        if fn == "COUNT" and arg == "*":
                            tup.append(len(grp))
                        else:
                            vals = [_sql_resolve_col(r, arg) for r in grp]
                            vals = [v for v in vals if v is not None]
                            if fn == "COUNT":
                                tup.append(len(vals))
                            elif fn == "SUM":
                                tup.append(sum(vals) if vals else 0)
                            elif fn == "AVG":
                                tup.append((sum(vals) / len(vals)) if vals else None)
                            elif fn == "MIN":
                                tup.append(min(vals) if vals else None)
                            elif fn == "MAX":
                                tup.append(max(vals) if vals else None)
                    else:
                        tup.append(_sql_resolve_col(grp[0], expr) if grp else None)
                out_rows.append(tuple(tup))

            if having_clause:
                hm = re.fullmatch(r"(.+?)\s*(=|!=|<>|<=|>=|<|>)\s*(.+)", having_clause.strip())
                if not hm:
                    raise KeryDBError(f"Unsupported HAVING clause: {having_clause!r}")
                h_expr, h_op, h_val = hm.group(1).strip(), hm.group(2), _sql_parse_lit(hm.group(3))
                h_idx = select_exprs.index(h_expr) if h_expr in select_exprs else -1
                if h_idx < 0:
                    raise KeryDBError(f"HAVING expression must appear in SELECT list: {h_expr!r}")
                ops_fn = {
                    "=": lambda a, b: a == b, "!=": lambda a, b: a != b, "<>": lambda a, b: a != b,
                    "<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b,
                }[h_op]
                out_rows = [r for r in out_rows if r[h_idx] is not None and ops_fn(r[h_idx], h_val)]

            if order_col:
                rev = (order_dir or "ASC").upper() == "DESC"
                idx = select_exprs.index(order_col) if order_col in select_exprs else 0
                out_rows.sort(key=lambda r: (r[idx] is None, r[idx]), reverse=rev)
            headers = [e.split(".")[-1] for e in select_exprs]
        else:
            if order_col:
                rev = (order_dir or "ASC").upper() == "DESC"
                rows.sort(key=lambda r: (_sql_resolve_col(r, order_col) is None, _sql_resolve_col(r, order_col)), reverse=rev)
            if raw_cols.strip() == "*":
                cols = [f"{p1}.{c['name']}" for c in tbl1["columns"]]
                if t2:
                    p2 = a2 or t2
                    cols += [f"{p2}.{c['name']}" for c in tbl2["columns"]]
            else:
                cols = select_exprs
            out_rows = [tuple(_sql_resolve_col(r, c) for c in cols) for r in rows]
            headers = [c.split(".")[-1] for c in cols]

        if is_distinct:
            out_rows = list(dict.fromkeys(out_rows))
        if offset_s is not None:
            out_rows = out_rows[int(offset_s) :]
        if limit_s is not None:
            out_rows = out_rows[: int(limit_s)]
        return out_rows, headers

    # ------------------------------------------------------------------
    # Diagnostics & Hardened SQLite Migration
    # ------------------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        with self._file_lock(exclusive=False):
            self._sync_from_disk_locked()
            snap_b = os.path.getsize(self.path) if self.path != ":memory:" and os.path.exists(self.path) else 0
            wal_b = os.path.getsize(self.wal_path) if self.wal_path and os.path.exists(self.wal_path) else 0
            blob_b = os.path.getsize(self.blob_path) if self.blob_path and os.path.exists(self.blob_path) else 0
            paged_docs = sum(1 for d in self._docs.values() if "_blob" in d)
            return {
                "encrypted": self.encrypted,
                "cipher": self.cipher_name,
                "docs": len(self._docs),
                "paged_docs": paged_docs,
                "sql_tables": {k: len(v["rows"]) for k, v in self._tables.items()},
                "kv_keys": len(self._kv),
                "cache_items": len(self._cache),
                "snapshot_bytes": snap_b,
                "wal_bytes": wal_b,
                "blob_bytes": blob_b,
                "total_bytes": snap_b + wal_b + blob_b,
                "pending_wal_ops": self._wal_ops,
            }

    def migrate_from_sqlite(self, sqlite_path: str) -> Dict[str, int]:
        sq_path = os.path.expanduser(sqlite_path)
        _reject_symlink(sq_path)
        if not os.path.exists(sq_path):
            raise KeryDBError(f"SQLite file not found: {sq_path}")
        imported: Dict[str, int] = {}
        conn = sqlite3.connect(f"file:{sq_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            tables = [
                r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            with self.transaction():
                for tbl in tables:
                    if any(tbl.endswith(sfx) for sfx in ("_data", "_idx", "_docsize", "_config", "_content")):
                        continue
                    safe_ns = re.sub(r"[^A-Za-z0-9_.:-]", "_", tbl)[:64] or "table"
                    quoted = tbl.replace('"', '""')
                    try:
                        rows = conn.execute(f'SELECT * FROM "{quoted}"').fetchall()
                    except sqlite3.Error:
                        continue
                    count = 0
                    for idx, row in enumerate(rows):
                        data = {
                            k: (v.decode("utf-8", errors="replace") if isinstance(v, bytes) else v)
                            for k, v in dict(row).items()
                        }
                        text_parts = [str(v) for v in data.values() if isinstance(v, str) and v.strip()]
                        doc_id = f"{safe_ns}:{data.get('id', idx)}"
                        self.put_doc(
                            namespace=safe_ns,
                            doc_id=doc_id,
                            title=str(data.get("title") or data.get("name") or ""),
                            text=" ".join(text_parts),
                            meta=data,
                        )
                        count += 1
                    imported[tbl] = count
        finally:
            conn.close()
        self.compact()
        return imported
