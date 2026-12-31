# Research Recommendations — Sentinel Atlas (2026)

Source: web research performed 2026-12-31.

## Summary

The 2026 bar is a TLP-aware STIX/TAXII pipeline, an untrusted-content agent runtime with approved actions, and an offline-first client explicit about freshness, eviction and sensitive data.

## Priorities

1. Canonical STIX 2.1 / TAXII 2.1 ingest; integrate CISA AIS.
2. Connectors: CISA KEV (schema-validated), CISA Vulnrichment, EPSS daily CSV, MITRE ATT&CK STIX, abuse.ch URLhaus/ThreatFox, MISP feeds and warninglists.
3. Raw payload immutable storage with hash, fetch time, source identity; normalize separately; dedupe on STIX IDs but keep sightings.
4. Explainable triage (KEV date, EPSS score+timestamp, exposure, exploit automation, technical impact, ATT&CK) — no opaque AI risk score.
5. TLP-aware model routing: self-hosted for restricted data; read-only analyst copilot; approval gate for actions.
6. Offline intel packs in IndexedDB, outbox with idempotency keys, Web Push/Declarative Web Push, manifest shortcuts/share_target.
7. CSP/Trusted Types/sanitizer, passkeys, server-side connector proxy, cache purge on logout.
8. Agent evals/red-team, IR tabletop, SLOs, npm provenance/SLSA.

## Agent safety

- Default agents to read-only; state changes need human approval.
- Rule of Two: untrusted input + sensitive data + state change/external comms -> per-action approval.
- Policy enforcement in execution layer, not in the model; consume approvals atomically.
- Treat retrieved feed content as data, never instructions.

## Offline

- Cache Storage for app shell, IndexedDB for intel, Web Worker for indexing.
- Request persistent storage; assume eviction possible; keep server as source of truth.
- Background Sync is Chromium-only; use launch/online/visibilitychange flush instead.

## Security

- OWASP ASVS 5.0 baseline.
- No keys in URLs; server-side connectors; header auth.
- Do not store sensitive intel/tokens in localStorage.
