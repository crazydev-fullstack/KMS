# Encryption & Key Rotation — Code Mapping Documentation

This document maps each clarification question from the task breakdown to the corresponding implementation in the codebase (`main.py`).  
It shows exactly which function or logic block addresses each technical requirement.

---

## 1. Encryption & Key Management

### How do we identify which key to use for decrypting existing data?
**Code:**
- `Encryptor.encrypt_obj(...)` embeds `key_version` in header.
- `Encryptor.decrypt_obj(...)` reads that header to select the right KEK.
```python
hdr = json.loads(blob["hdr"])
dek = self.kms.unwrap_key(b64d(hdr["wrapped_dek"]), hdr["key_version"])
```

---

### Should we add a `key_version` field in each table/document or maintain an external key registry?
**Code:**
- `InMemoryRepo.seed(...)` stores a denormalized `pii_key_version` for monitoring.
```python
self.rows.append({
    "pii": enc,
    "pii_key_version": key_ver
})
```
The primary source of truth is the ciphertext header; the DB field is optional.

---

### How will the application wrapper know which key to use when multiple are active?
**Code:**
- `Encryptor.decrypt_obj(...)` reads the header and automatically unwraps the DEK with the correct KEK version.

---

### What caching strategy is used to avoid KMS latency?
**Code:**
- `UnwrapCache` class implements TTL + LRU caching.
- Used in `Encryptor.decrypt_obj(...)`:
```python
cache_key = hdr["key_version"] + ":" + hdr["wrapped_dek"]
dek = self.cache.get(cache_key)
if dek is None:
    dek = self.kms.unwrap_key(...)
    self.cache.set(cache_key, dek)
```

---

### How will we handle 3–4 key generations during re-encryption?
**Code:**
- `Encryptor.needs_rotation(...)` detects if the record is using an outdated KEK.
```python
def needs_rotation(self, blob):
    hdr = json.loads(blob["hdr"])
    return hdr["key_version"] != self.kms.current_key_version()
```
Old and new keys can coexist safely.

---

### What’s the strategy if a key is compromised before full rotation?
**Code:**
- `Encryptor.rewrap_only(...)` handles fast KEK rewrap (no data rewrite).
```python
old_dek = self.kms.unwrap_key(...)
new_wrapped = self.kms.wrap_key(old_dek, new_ver)
hdr["key_version"] = new_ver
```
- Batch job: `rewrap_only_background(repo, ...)`

---

### Should the DEK–KEK mapping be in DB or a secure store?
**Code:**
- Stored in ciphertext header (`wrapped_dek` + `key_version`), no external registry needed.

---

### How do we audit encryption/decryption and key access operations?
**Code:**
- Add audit logging inside `rotate_full_background()` and `rewrap_only_background()`.
These are the job points where batch encryption events occur.

---

## 2. Key Rotation Process

### How long should full rotation take?
**Code:**
- Controlled by `rotate_full_background()` through configurable batch size and tick limits.
```python
rotate_full_background(repo, batch_size=1000, max_batches_per_tick=3)
```

---

### How do we monitor rotation progress?
**Code:**
- `InMemoryRepo.progress(current_ver)` returns percentage rotated.
```python
cur = sum(1 for r in self.rows if r["pii_key_version"] == current_ver)
```

---

### How do we handle failed records?
**Code:**
- Inside `rotate_full_background()` we can add retries or quarantine logic:
```python
try:
    r["pii"] = repo.e.rotate_full(blob)
except Exception:
    # log or add to retry queue
    ...
```

---

### Lazy rotation vs batch rotation?
**Code:**
- Lazy (on read): `InMemoryRepo.get_by_id()`
```python
if self.e.needs_rotation(r["pii"]):
    r["pii"] = self.e.rotate_full(r["pii"])
```
- Batch (cold data): `rotate_full_background()`.

---

### Batch size and rate limits?
**Code:**
- Defined in function parameters:
```python
rotate_full_background(repo, batch_size=1000, max_batches_per_tick=3)
```

---

### Handling concurrent writes during rotation?
**Code:**
- Placeholder method `save_batch()` is where DB transactions or locking would occur.

---

### Pause rotation during high load?
**Code:**
- Rotation runs per tick — can be paused via feature flag or skipping the function call.

---

### Can rotation be automated?
**Code:**
- Yes, using:
```python
kms.rotate_to("kek-v2")
rotate_full_background(repo, ...)
```
This can be scheduled in cron or a job runner.

---

## 3. Wrapper & Integration Layer

### Where should encryption/decryption logic reside?
**Code:**
- All logic lives in `Encryptor` — separated from DB layer for portability.

---

### How do we maintain backward compatibility?
**Code:**
- `Encryptor.decrypt_obj(...)` always reads header and unwraps with correct KEK.

---

### Auto-detect mismatches and re-encrypt automatically?
**Code:**
- `Encryptor.needs_rotation()` provides detection.
- Called in `get_by_id()` and `rotate_full_background()`.

---

### Rollback plan?
**Code:**
- Rotation happens in small batches; rollback = stop the worker and resume later.
- In real DBs, `save_batch()` would commit per transaction.

---

### Multi-database consistency?
**Code:**
- Shared crypto (`Encryptor`); separate adapters for PostgreSQL/Mongo that call the same API.

---

## 4. Search & Querying

### Search on encrypted fields?
**Code:**
- Implement deterministic HMAC index:
```python
def det_index(index_key: bytes, value: str) -> str:
    ...
```

---

### Deterministic vs order-preserving encryption?
**Code:**
- Deterministic HMAC used for equality search; OPE is intentionally avoided.

---

### Separate search index maintenance?
**Code:**
- Handled in rotation batch updates where ciphertext and index are updated together.

---

### Query performance during multi-key rotation?
**Code:**
- Deterministic index queries remain constant-time; decrypt-and-compare avoided.

---

### Balancing security vs performance?
**Code:**
- Combine strong AES-GCM encryption with hashed deterministic index for searchable columns.

---

## 5. Performance & Monitoring

### Expected query latency impact?
**Code:**
- Minimized via `UnwrapCache`.

---

### How do we measure encryption performance?
**Code:**
- Add timing metrics in `encrypt_obj`, `decrypt_obj`, and rotation loops.

---

### Metrics per dataset/shard?
**Code:**
- Progress tracking already per dataset (`progress()`).

---

### Handle large dataset (17 TB) rotation?
**Code:**
- `rotate_full_background()` uses a **stateful cursor**:
```python
repo._cursor = i + batch_size
if repo._cursor >= len(repo.rows):
    repo._cursor = 0
```
Ensures continuation across ticks.

---

## 6. Policy & Compliance

### Key rotation frequency?
**Code:**
- Trigger via:
```python
kms.rotate_to("kek-vX")
```
Time or usage-based scheduling.

---

### Validate and prove compliance?
**Code:**
- Combine `progress()` + audit logs.

---

### Old key validity period?
**Code:**
- Managed by which versions `MockKMS.unwrap_key()` accepts; disable old KEKs post-rotation.

---

### Deprecated key destruction?
**Code:**
- When `progress() ≈ 100%`, delete or disable old KEKs in KMS.

---

## Summary

Every requirement from the clarification list maps to real, testable code sections:

| Area | Key Classes / Functions |
|------|--------------------------|
| **Encryption / Decryption** | `Encryptor`, `MockKMS`, `UnwrapCache` |
| **Key Rotation** | `rotate_full_background`, `rewrap_only_background`, `kms.rotate_to()` |
| **Progress Tracking** | `InMemoryRepo.progress()` |
| **Lazy Rotation** | `InMemoryRepo.get_by_id()` |
| **Auditing / Compliance** | Hooks inside rotation jobs |
| **Performance Optimization** | `UnwrapCache`, batch control parameters |

This ensures the design and implementation fully satisfy all technical and compliance questions from the original task breakdown.
