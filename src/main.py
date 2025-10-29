import os, json, time, random, base64
from collections import deque
from typing import List, Dict, Any, Iterable

# ---------- crypto ----------
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def b64e(b: bytes) -> str: return base64.b64encode(b).decode("ascii")
def b64d(s: str) -> bytes: return base64.b64decode(s.encode("ascii"))

CURRENT_ALG = "AES-256-GCM"

class MockKMS:
    """Mock KMS. Replace with AWS/GCP/Azure KMS calls later."""
    def __init__(self, version="kek-v1"):
        self.current = version

    def current_key_version(self) -> str:
        return self.current

    def rotate_to(self, new_version: str):
        self.current = new_version

    def wrap_key(self, dek: bytes, version: str) -> bytes:
        # Mock wrap: bind bytes to version
        return b"v:" + version.encode() + b":" + dek

    def unwrap_key(self, wrapped: bytes, version: str) -> bytes:
        prefix = b"v:" + version.encode() + b":"
        if not wrapped.startswith(prefix):
            raise ValueError("KEK version mismatch or disabled")
        return wrapped[len(prefix):]

class UnwrapCache:
    """TTL + size-bounded cache for unwrapped DEKs to reduce KMS calls."""
    def __init__(self, ttl=600, maxsize=10000):
        self.ttl, self.maxsize = ttl, maxsize
        self.store: Dict[str, Any] = {}
        self.order = deque()

    def get(self, k):
        v = self.store.get(k)
        if not v:
            return None
        plain, ts = v
        if time.time() - ts > self.ttl:
            self.store.pop(k, None)
            return None
        return plain

    def set(self, k, val):
        self.store[k] = (val, time.time())
        self.order.append(k)
        if len(self.order) > self.maxsize:
            old = self.order.popleft()
            self.store.pop(old, None)

class Encryptor:
    """Envelope encryption wrapper."""
    def __init__(self, kms: MockKMS, cache: UnwrapCache | None = None):
        self.kms = kms
        self.cache = cache or UnwrapCache()

    def encrypt_obj(self, obj: Any) -> Dict[str, Any]:
        data = json.dumps(obj, separators=(",", ":")).encode()
        dek = os.urandom(32)
        iv = os.urandom(12)
        ct = AESGCM(dek).encrypt(iv, data, None)
        ver = self.kms.current_key_version()
        wrapped = self.kms.wrap_key(dek, ver)
        hdr = {
            "alg": CURRENT_ALG,
            "key_version": ver,
            "dek_id": os.urandom(8).hex(),
            "wrapped_dek": b64e(wrapped),
            "iv": b64e(iv),
            "ts": int(time.time()),
        }
        return {"_enc": True, "hdr": json.dumps(hdr, separators=(",", ":")), "ct": b64e(ct)}

    def decrypt_obj(self, blob: Dict[str, Any]) -> Any:
        hdr = json.loads(blob["hdr"])
        cache_key = hdr["key_version"] + ":" + hdr["wrapped_dek"]
        dek = self.cache.get(cache_key)
        if dek is None:
            dek = self.kms.unwrap_key(b64d(hdr["wrapped_dek"]), hdr["key_version"])
            self.cache.set(cache_key, dek)
        plain = AESGCM(dek).decrypt(b64d(hdr["iv"]), b64d(blob["ct"]), None)
        return json.loads(plain.decode())

    def needs_rotation(self, blob: Dict[str, Any]) -> bool:
        hdr = json.loads(blob["hdr"])
        return hdr["key_version"] != self.kms.current_key_version()

    def rotate_full(self, blob: Dict[str, Any]) -> Dict[str, Any]:
        """Full rotate = new DEK + wrap under current KEK."""
        obj = self.decrypt_obj(blob)
        return self.encrypt_obj(obj)

    def rewrap_only(self, blob: Dict[str, Any]) -> Dict[str, Any]:
        """Rewrap-only = keep DEK, just wrap it under the current KEK."""
        hdr = json.loads(blob["hdr"])
        old_dek = self.kms.unwrap_key(b64d(hdr["wrapped_dek"]), hdr["key_version"])
        new_ver = self.kms.current_key_version()
        new_wrapped = self.kms.wrap_key(old_dek, new_ver)
        hdr["key_version"] = new_ver
        hdr["wrapped_dek"] = b64e(new_wrapped)
        return {"_enc": True, "hdr": json.dumps(hdr, separators=(",", ":")), "ct": blob["ct"]}

# ---------- mock repo ----------
class InMemoryRepo:
    def __init__(self, encryptor: Encryptor):
        self.e = encryptor
        self.rows: List[Dict[str, Any]] = []
        self._cursor = 0  # stateful index for the next batch start

    def seed(self, n=5000):
        for i in range(n):
            pii = {"name": f"User {i}", "email": f"user{i}@x.test"}
            enc = self.e.encrypt_obj(pii)
            key_ver = json.loads(enc["hdr"])["key_version"]
            self.rows.append({
                "id": i,
                "pii": enc,
                "pii_key_version": key_ver,
                "meta": {"tier": random.choice(["free", "pro"])}
            })

    def get_by_id(self, rid: int) -> Dict[str, Any] | None:
        for r in self.rows:
            if r["id"] == rid:
                # Optional lazy rotate on read:
                if self.e.needs_rotation(r["pii"]):
                    r["pii"] = self.e.rotate_full(r["pii"])
                    r["pii_key_version"] = json.loads(r["pii"]["hdr"])["key_version"]
                out = dict(r)
                out["pii"] = self.e.decrypt_obj(out["pii"])
                return out
        return None

    def iterate_batches_from(self, start: int, batch_size: int):
        n = len(self.rows)
        i = start
        while i < n:
            yield i, self.rows[i:i + batch_size]
            i += batch_size

    def save_batch(self, batch: List[Dict[str, Any]]):
        # No-op for in-memory; real repos would persist updates in a tx.
        pass

    def progress(self, current_ver: str) -> float:
        total = len(self.rows) or 1
        cur = sum(1 for r in self.rows if r["pii_key_version"] == current_ver)
        return 100.0 * cur / total

# ---------- rotators with cursor ----------
def rotate_full_background(repo: InMemoryRepo, batch_size=1000, max_batches_per_tick=3, sleep=0.0):
    """
    Processes up to `max_batches_per_tick` batches starting from repo._cursor,
    moving the cursor forward so the next call continues where we left off.
    """
    touched = 0
    batches_done = 0
    for i, batch in repo.iterate_batches_from(repo._cursor, batch_size):
        for r in batch:
            blob = r["pii"]
            if isinstance(blob, dict) and blob.get("_enc"):
                if repo.e.needs_rotation(blob):
                    r["pii"] = repo.e.rotate_full(blob)
                    r["pii_key_version"] = json.loads(r["pii"]["hdr"])["key_version"]
                    touched += 1
            else:
                # Legacy plaintext path: encrypt now
                r["pii"] = repo.e.encrypt_obj(blob)
                r["pii_key_version"] = json.loads(r["pii"]["hdr"])["key_version"]
                touched += 1
        repo.save_batch(batch)
        batches_done += 1
        repo._cursor = i + batch_size  # advance cursor
        if sleep:
            time.sleep(sleep)
        if batches_done >= max_batches_per_tick:
            break
    # wrap to beginning if we reached the end
    if repo._cursor >= len(repo.rows):
        repo._cursor = 0
    return touched

def rewrap_only_background(repo: InMemoryRepo, batch_size=5000, max_batches_per_tick=9999):
    touched = 0
    batches_done = 0
    for i, batch in repo.iterate_batches_from(0, batch_size):
        for r in batch:
            blob = r["pii"]
            if isinstance(blob, dict) and blob.get("_enc"):
                r["pii"] = repo.e.rewrap_only(blob)
                r["pii_key_version"] = json.loads(r["pii"]["hdr"])["key_version"]
                touched += 1
        repo.save_batch(batch)
        batches_done += 1
        if batches_done >= max_batches_per_tick:
            break
    return touched

# ---------- demo ----------
if __name__ == "__main__":
    kms = MockKMS("kek-v1")
    enc = Encryptor(kms)
    repo = InMemoryRepo(enc)

    # Seed data
    repo.seed(n=5000)
    print(f"Seeded: {len(repo.rows)} rows. Progress: {repo.progress(kms.current_key_version()):.2f}% current")

    # Read sample (proves decrypt works)
    sample = repo.get_by_id(42)
    print("Sample read (decrypted email):", sample["pii"]["email"])

    # Rotate KEK to start a new cycle
    kms.rotate_to("kek-v2")
    print("KEK rotated to:", kms.current_key_version(),
          "| Progress now:", f"{repo.progress(kms.current_key_version()):.2f}%")

    # Background full rotation (new DEKs) with cursor advancing every tick
    touched_total = 0
    tick = 0
    while repo.progress(kms.current_key_version()) < 99.9:
        tick += 1
        touched = rotate_full_background(repo, batch_size=1000, max_batches_per_tick=3, sleep=0.0)
        touched_total += touched
        print(f"Tick {tick}: touched {touched_total} total, progress {repo.progress(kms.current_key_version()):.2f}%")

    print("Full rotation complete. Final progress:", f"{repo.progress(kms.current_key_version()):.2f}%")

    # Later: KEK compromise → rewrap-only to a new KEK (fast; no data rewrite)
    kms.rotate_to("kek-v3")
    rewrap_only_background(repo, batch_size=5000)
    print("Rewrap-only to", kms.current_key_version(), "done. Progress:",
          f"{repo.progress(kms.current_key_version()):.2f}%")
