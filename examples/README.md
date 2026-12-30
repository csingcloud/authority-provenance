# Examples

Every example is **synthetic**, with no real people, systems or data. The
records are built from a fictional organization (the State of Trescott
Department of Transportation); the test vector uses placeholder values and
the published RFC 8032 test key. All three valid records carry `"synthetic": true`
inside their seals.

| File | What it is | CONFORMANCE | INTEGRITY | SIGNATURE | ISSUER TRUST | Failure | Exit |
|---|---|---|---|---|---|---|---|
| `trescott-agents-2026-10-07.bundle.json` | A signed record for one Authorization and one cycle, from a corpus dated 2026-10-07 | PASS | PASS | VALID | NOT_ESTABLISHED | none | 0 |
| same, with `--key` set to the issuer key below | The same record, with the issuer key supplied out of band | PASS | PASS | VALID | TRUSTED | none | 0 |
| same, with `--key` set to any other valid key | The same record, with a key that does not match | PASS | PASS | VALID | MISMATCH | `ISSUER_TRUST_MISMATCH` | 1 |
| `negative/corrupted-tampered-payload.json` | The valid record with `payload.synthetic` changed from `true` to `false`; seal and signature untouched | PASS | FAIL | VALID | NOT_ESTABLISHED | `DIGEST_MISMATCH` | 1 |
| `negative/corrupted-malformed-envelope.json` | The valid record with the top-level `seal` member removed | FAIL | NOT_ESTABLISHED | NOT_ESTABLISHED | NOT_ESTABLISHED | `MALFORMED_ENVELOPE` | 2 |
| `trescott-agents-2026-10-07.standing-summary.bundle.json` | The first record with the optional `standing_summary` member added (`FORMAT.md` §1.12), sealed and signed again under the same synthetic issuer key | PASS | PASS | VALID | NOT_ESTABLISHED | none | 0 |
| `negative/corrupted-tampered-standing-summary.json` | That record with the first summary entry's `lifecycle_status` changed from `deleted` to `active`; seal and signature untouched | PASS | FAIL | VALID | NOT_ESTABLISHED | `DIGEST_MISMATCH` | 1 |
| `vectors/minimal-signed-envelope.json` | The `FORMAT.md` §2.2 test vector: a minimal record signed with the RFC 8032 TEST 1 key | PASS | PASS | VALID | NOT_ESTABLISHED | none | 0 |

The first example is a record from a synthetic corpus dated 2026-10-07. For
publication, three strings in its `disclosure` object were reworded and the
record was re-sealed and re-signed under the same synthetic issuer key.

Both tampered examples validate against `schema/bundle.schema.json`. A schema
cannot detect a relabelled record; the seal does.

**Issuer key of both Trescott examples** (raw Ed25519, hex):

```
8b237d788e8eaaef550c6d125823fa45f1fd5fc29b2c88bdf871119471fc1312
```

**SHA-256 of `trescott-agents-2026-10-07.bundle.json`:**

```
2b8724e3fd355538262deae65ad5bad25cf08d1ca0251e6e4b29ff07965d47a0
```

**SHA-256 of `trescott-agents-2026-10-07.standing-summary.bundle.json`:**

```
788dec9fddfc2a82261a1de0f4115f41322a8063cba07654915f2f6a53857b3a
```

`expected/trescott-agents-2026-10-07.standing-summary.txt` is the reference
verifier's text report for that record, as printed by
`python ap_verify.py ../examples/trescott-agents-2026-10-07.standing-summary.bundle.json`
from the `verifier/` directory. The summary states, for the record's own
cycle, that the approver and activator accounts were recorded as deleted and
not currently attested. It names no person. The tampered copy shows that the
summary is under the seal: changing one status breaks INTEGRITY.

The first example carries 4 evaluated, 12 not-evaluated and 3 withheld roster
conditions, and 4 conformant determinations. A verifier reports the
approver's immutable identity key, lifecycle, actor continuity, drift states
and revalidation as not included: this record does not carry them. For the
record with the standing summary, the verifier prints the summary under
`lifecycle` and still reports the immutable identity key as not included.
