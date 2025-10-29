# Key Rotation POC — Envelope Encryption

## Problem
- Compliance requires periodic rotation of encryption keys; we must avoid downtime and data rewrites where possible.

## Solution Overview
- **Envelope encryption**: data -> DEK -> wrapped by KEK (in KMS).
- **KEK rotation**: rewrap DEKs only. No data rewrite.
- **DEK rotation**: hybrid (lazy on read + batched for cold data).

## Data Model (per record)
- ciphertext, iv(12B), tag(16B), key_id, key_version, alg("AES-256-GCM")

## Components
- mock_kms: issues KEK versions; unwrap/wrap.
- key_registry: stores DEKs (wrapped), id, version, status.
- crypto: AES-GCM helpers (encrypt/decrypt with AAD).
- services: write (encrypt), read (decrypt + optional lazy rotate),
  rotate_kek (rewrap DEKs), rotate_dek (batch).

## Flows
1) Write: fetch active DEK -> encrypt -> store metadata.
2) Read: fetch DEK by (id, version) -> decrypt -> (optional) lazy re-encrypt.
3) KEK rotate: generate new KEK version -> rewrap all DEKs.
4) DEK rotate: create DEK v+1; batch re-encrypt N rows with throttle.

## How to Deploy for Real
- Replace mock_kms with AWS/GCP/Azure KMS API.
- Store DEKs in secure table; records in PG/Mongo; same metadata.
- Run jobs as K8s CronJobs / Lambdas; dashboards/alerts.

## Risks & Mitigations
- Throughput: throttle writes; run off-peak; cache DEKs.
- Integrity: can-decrypt probes; idempotent batches; audit logs.
- Rollback: keep previous KEK/DEK versions until validation passes.

## Success Criteria Mapping
- No downtime (KEK rewrap only)
- Old data decryptable via multi-key reads
- Minimal latency (DEK cache; AES-GCM)
- Runbooks + automation (jobs/scripts)