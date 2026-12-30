# Evidence model

Evidence is the contract of LayerTrace: a finding is only as good as its
traceability. Every evidence record answers: *which artifact, what was observed,
how was it detected, how sure are we, and what did it derive from?*

## Record

```json
{
  "evidence_id": "ev-1f0c...",
  "artifact_sha256": "9f86d0...",
  "evidence_type": "FILE_TYPE_DETECTED",
  "source_offset": 0,
  "description": "Detected PE: PE executable (MZ header with valid PE signature)",
  "detection_method": "magic-signature",
  "confidence": "CONFIRMED",
  "parent_evidence_id": null,
  "tool_version": "0.1.0"
}
```

`evidence_id` is derived from a length-prefixed SHA-256 digest of every other
field (plus a domain tag). It is therefore reproducible and content-bound:
editing any field breaks verification, and two runs over the same input produce
the same IDs. Adding an identical record twice is idempotent.

## Confidence classes

| Class | Meaning | Examples |
| ----- | ------- | -------- |
| `CONFIRMED` | directly observed or measured | signature match; parsed header; extracted entry; recomputed hash; entropy value |
| `PROBABLE` | inference supported by several indicators | packing heuristic (high entropy + packer section + sparse imports); Base64 decode of printable text |
| `UNVERIFIED` | a lead, not a conclusion | string category match (`URL`, `PROCESS_INJECTION_API`); embedded magic that did not parse |

Rules enforced in code:

- A magic number alone never yields `CONFIRMED` for a *type* unless the format
  was structurally validated (PE needs `MZ` + valid `e_lfanew` + `PE\0\0`).
- Packing indicators keep the confidence assigned by the parser; they are never
  upgraded to `CONFIRMED`.
- String categories are always `UNVERIFIED`: a URL in a binary is a fact, that
  it is a command-and-control server is not.
- Unknown content is recorded as `FILE_TYPE_UNKNOWN` with `UNVERIFIED`
  confidence and an explicit "type is not assumed" description.
- Extension mismatches are `CONFIRMED` because both facts (extension, content)
  were observed directly.

## Chain

Records are append-only. `parent_evidence_id` must point to a record that
appears **earlier** in the ledger. Roots (file type evidence) have no parent;
layer evidence chains to the parent layer's evidence; binary evidence chains to
its artifact's file-type evidence.

## Ledger verification

`EvidenceLedger::verify()` checks:

1. every `evidence_id` equals the recomputed content ID,
2. IDs are unique,
3. `artifact_sha256` is 64 lowercase hex characters,
4. every record carries the ledger's tool version,
5. descriptions and detection methods are non-empty,
6. every parent exists and precedes its child.

`layertrace verify` additionally checks that every evidence artifact exists in
the content-addressed store and matches its digest.

## Authenticity (separate from integrity)

A SHA-256 seal proves that a report is internally consistent; it does **not**
prove who produced it, because anybody can recompute it. Optional Ed25519
signatures close that gap:

- `layertrace sign <case-id> --key <seed>` signs the canonical report
  representation and writes `report.sig.json` next to it.
- The private key is only read by `sign`; it is never copied into the case,
  the report or the signature record. On Windows it is DPAPI-protected for the
  current user and ACL-restricted.
- Trust anchors are managed independently of the report:
  `layertrace trust import|list|revoke`. `layertrace verify <case-id>` consults
  the trust store; `--trusted-key <pubkey-file>` remains available for ad-hoc
  anchors.
- A signed case without a trusted key, with an unknown key or with a **revoked**
  key fails the authenticity check. An unsigned case reports `UNSIGNED` and
  remains verifiable for integrity (backward compatible).
- A report modified after signing fails both the seal and the signature; a
  report modified and re-sealed passes the seal but fails the signature.
- `signed_at` is self-asserted: there is no trusted timestamp authority, so no
  trusted signing time is claimed.
