# Cloud analysis payload contract

## Status and authorization

This contract defines the minimized, pseudonymized `cloud-payload-v1` schema
produced locally by the Python privacy engine (`src/security/worker_api.py` via
Pyodide Web Worker) and validated in JavaScript (`src/security/cloudPayloadV1.js`
and `src/ai/hybridRouter.js`). **Private AI never permits cloud fallback. Cloud-assisted AI uses
Firebase Hybrid SDK automatic cloud fallback only after local
sanitization, strict payload validation, and explicit user consent
bound to the exact approved outbound content.** Raw
logs, events, credentials, alert IDs, evidence event IDs, pseudonym maps,
unrestricted metadata, absolute timestamps, and recommendations must not be sent.

Cloud-assisted inference uses the Firebase AI Logic Hybrid SDK
(`InferenceMode.PREFER_ON_DEVICE`) with App Check protection and is permitted
only after:
1. Local Privacy Firewall construction and validation of an immutable
   `cloud-payload-v1` snapshot (`isVerifiedCloudSnapshot`).
2. Strict residual-sensitive-data scanning in `hybridRouter.js`.
3. Fresh, single-use, immutable user consent bound to the exact final outbound
   content fingerprint (`ConsentDialog`).

Callers must obtain explicit consent for the specific analysis and supply
`authorized=True` to `build_cloud_payload`. The default is denial. Missing
authorization, malformed alerts, unsupported values, extra fields, invalid
relative time, or residual sensitive content raises `CloudPayloadRejected`.

## Allowlisted payload

The only top-level fields are:

| Field | Contract |
| --- | --- |
| `schema_version` | Fixed string `"1"` |
| `rule_id` | Supported detector rule ID `R01`–`R07` |
| `severity` | `low`, `medium`, `high`, or `critical` |
| `category` | `security` or `operational_anomaly` |
| `source` | `OpenSSH`, `Linux`, or `Apache` |
| `entities` | Optional pseudonymized source IP and username only |
| `event_count` | Positive integer |
| `relative_time` | Null or a minimized relative-time object |
| `evidence_summary` | Sanitized rule/evidence summary, never raw evidence |

Entity aliases include a random investigation-context tag, e.g.
`IP_A1B2C3D4_001` or `USER_A1B2C3D4_001`. The tag supports correlation only
within that local investigation context. Pseudonym maps stay in memory and
are not serialized. `relative_time` accepts only `elapsed_seconds`,
`delta_from_previous_seconds`, and a recognized `basis`; absolute timestamps,
sequence numbers, segments, and other metadata are rejected or omitted.

The builder validates the existing alert schema before selecting fields, then
constructs the output object explicitly rather than forwarding the alert.
`validate_cloud_payload` rejects unexpected keys and scans allowed content
again for residual sensitive patterns.

## Example

Illustrative fictional input values are sanitized before any possible future
transmission:

```json
{
  "rule_id": "R01",
  "severity": "medium",
  "category": "security",
  "source": "OpenSSH",
  "entities": {
    "source_ip": "IP_A1B2C3D4_001",
    "username": "USER_A1B2C3D4_001"
  },
  "event_count": 5,
  "relative_time": {
    "elapsed_seconds": 30,
    "delta_from_previous_seconds": 5,
    "basis": "source_relative_wall_clock"
  },
  "evidence_summary": "Repeated failed logins from one source"
}
```

Actual payloads also contain `schema_version`. This example is a contract
illustration, not a transmission or cloud-service integration.

## Integration architecture

The React/Vite frontend runs the Python parser, detector, and privacy engine
inside an isolated Pyodide Web Worker (`src/security/security.worker.js`).
The browser retains raw logs and pseudonym maps in memory only.

- **Firebase Hybrid SDK & App Check**: `src/ai/hybridRouter.js` integrates
  with `firebase/ai` using `InferenceMode.PREFER_ON_DEVICE` and
  `useLimitedUseAppCheckTokens: true` (`src/ai/appCheck.js`).
- **Production cloud gate**: `CLOUD_EXECUTION_ENABLED` is currently `false` in
  `src/ai/hybridRouter.js`, blocking live cloud inference in production builds
  even after consent until live verification is authorized.
- **Exact outbound approval & single-use consent**: Consent (`ConsentDialog`)
  is bound to the exact frozen outbound snapshot (including prompt, model, and
  generation config) via content fingerprint, and receipts are tracked in a
  `WeakSet` so they cannot be reused or applied to modified requests.
- **Cancellation limitations**: Cancelling before dispatch prevents execution,
  and cancelling in flight discards late local results, but cancelling a
  dispatched cloud request cannot retract data already transmitted.
- **Direct cloud helper restrictions**: Direct cloud helpers in
  `src/ai/cloudAI.js` remain disabled (`cloudAI/cloud-analysis-disabled`) to
  prevent bypassing the router.
- **Pattern-based detection limitations**: Regex and pattern-based scanning in
  the Python privacy engine and `hybridRouter.js` cannot guarantee detection of
  every unstructured or context-dependent secret; users must inspect the exact
  outbound payload in `ConsentDialog` before approving.
