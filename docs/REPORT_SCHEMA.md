# Verification report schema

`schema_version: "1.0"` is the cross-language public contract. Rust structs, Python dictionaries, Go structs, CLI JSON, and browser objects use the same snake-case field names.

Additive fields may appear within schema 1.x. A field removal, rename, type change, or semantic change requires a new major schema version.

## Top-level fields

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Public report contract version. |
| `profile` | string | Validation policy that produced the report: `c2pa-2.2` (`spec_version: "2.2"`), `c2pa-2.4` (default, and `spec_version: "2.4"`) or `c2pa-2.5` (`spec_version: "2.5"`, the published C2PA 2.5 standard). `manifest_report.engine_profile.spec_version` carries the same choice; under `c2pa-2.5` it is present even when no manifest was located. |
| `mime_type` | string | Normalized MIME type used to choose the container reader. |
| `present` | boolean | A readable active C2PA manifest is present. |
| `integrity` | string | `valid`, `invalid`, or `absent`. This is not a trust decision. |
| `signature` | string | `valid`, `invalid`, `missing`, or `unknown`. |
| `hard_binding` | string | `match`, `mismatch`, `missing`, or `unknown`. |
| `trust` | object | Trust evaluation against packaged defaults and optional caller material. |
| `policy` | object or null | Always null in the public SDK. Managed policy is a hosted product concern. |
| `managed_receipt` | object or null | Always null in the public SDK. |
| `validation_state` | string | Engine state: `Valid`, `Invalid`, `Trusted`, or `None`. |
| `validation_results` | object | Stable validation status entries split into success, informational, and failure buckets. |
| `manifest_report` | object | Detailed active-manifest and manifest-store reader report. For a PDF with incremental updates it also carries `pdf_incremental_history`, one entry per update section that introduced a manifest store, each validated against the file as it stood at that section. The newest readable store still decides the top-level verdict. |
| `content_credentials` | object or null | C2PA 2.4 Content Credentials JSON (crJSON) view of the manifest store. Emitted only under `strict_conformance`; null otherwise. |
| `network` | object | What the verification did, or could have done, on the network. Added in 1.0 as an additive field; a report written before it is read with `enabled: false` and empty lists. |

`content_credentials` follows the C2PA 2.4 crJSON specification: `manifests` runs in reverse store order so the active manifest is `manifests[0]`, each manifest carries `label`, `assertions`, one of `claim` (v1) or `claim.v2` (v2), `signature`, and `validationResults` (with `validationTime` and `specVersion`), and CBOR byte strings appear as `b64'<base64>'`. It is a derived view for conformance evaluation, not a source of cryptographic truth; verdicts live in `validation_results`.

`manifest_report` spends from one bounded decoded-value budget per verification. If hostile claim or assertion data exhausts it, the affected nested value is replaced by `{"_encypher_omitted": "..."}`; validation results and the surrounding report shape remain intact.

## Network object

Online checks are off by default, and `network` is present either way. When they are off, `needed` still lists what a fetch would settle, so a caller can see what allowing one would do without making one.

| Field | Type | Meaning |
|---|---|---|
| `enabled` | boolean | Whether this verification was allowed to fetch. |
| `needed` | array of objects | Every network resource the file references. |
| `requests` | array of objects | Every request that was attempted. Empty when `enabled` is false. |

Each `needed` entry carries a `kind` and the fields that kind implies:

| `kind` | Fields |
|---|---|
| `remote_manifest` | `uri` |
| `ocsp` | `purpose` (`claim_signer` or `cawg_identity`), `responder_url`, `certificate_sha256`, and `assertion_label` when the purpose is `cawg_identity` |
| `did_document` | `did`, `url` |
| `external_data` | `uri`, `assertion_label` |

Each `requests` entry carries `purpose` (`remote_manifest`, `ocsp.claim_signer`, `ocsp.cawg_identity`, `did_document`, or `external_data`), `url`, `outcome`, and a one-line `detail`. `outcome` is:

| Value | Meaning |
|---|---|
| `fetched` | The body arrived and was used as evidence. |
| `failed` | The server or the network did not deliver: a DNS failure, a refused connection, an HTTP error, a cross-origin refusal in a browser, a body that was not what it claimed to be. |
| `blocked` | This SDK refused: a forbidden address, a plaintext URL, an oversized body, too many redirects. |
| `skipped` | The request was never made: the per-verification request budget was spent, or the surface cannot make that kind of request. |

```json
"network": {
  "enabled": true,
  "needed": [{"kind": "remote_manifest", "uri": "https://manifests.example.com/photo.c2pa"}],
  "requests": [{
    "purpose": "remote_manifest",
    "url": "https://manifests.example.com/photo.c2pa",
    "outcome": "fetched",
    "detail": "20416 bytes"
  }]
}
```

Fetched material is evidence, never a verdict. It is supplied to a second, entirely offline verification pass, which reaches the verdict the same way it would for material a caller had passed in.

## Trust object

| Field | Values | Meaning |
|---|---|---|
| `status` | `valid_for_supplied_material`, `not_valid_for_supplied_material`, `not_evaluated` | Whether the signer validates under the static material evaluated for this run. |
| `basis` | `bundled_static_material`, `bundled_and_caller_supplied_static_material`, `caller_supplied_static_material`, `none` | Source of the trust decision. |
| `validation_time` | RFC 3339 string | Certificate validity instant used for this run. |
| `revocation.status` | `revoked`, `not_revoked`, `not_checked` | Result from usable evidence embedded in the asset. |
| `revocation.source` | `embedded_ocsp`, `online_ocsp`, `none` | Evidence source. `online_ocsp` appears only when online checks were allowed and a responder answered. |
| `revocation.responder_signature` | `valid`, `not_applicable` | Whether the embedded response passed the verifier's response checks. |
| `freshness.status` | `unknown` | Public v1 does not fetch a current freshness source. |
| `freshness.as_of` | RFC 3339 string or null | Evidence time when one can be stated. Public v1 returns null. |

## Validation results

Each status has:

```json
{
  "code": "assertion.dataHash.match",
  "url": "self#jumbf=/c2pa/.../c2pa.assertions/c2pa.hash.data",
  "explanation": "asset hash valid"
}
```

A status may additionally carry a `details` object with machine-readable evidence for extension codes; CAWG statuses use it for fields such as `trust_source`, `anchor_fingerprint` (lowercase hex SHA-256 of the configured certificate that accepted a trusted identity), `accepted_eku`, `payload_encoding`, `timestamp_trusted`, `chain_trusted`, and `revocation_status`.

`details.credential_sha256` is lowercase hex SHA-256 of the exact DER bytes of the `x5chain` leaf selected by the CAWG X.509 validator. The existing selector accepts integer label 33 or legacy text label `x5chain` from either COSE header bucket and gives the integer label precedence across forms. The field therefore identifies the certificate whose key the validator selected; it does not prove the certificate bytes were in the protected bucket. It appears on `cawg.identity.trusted`, `cawg.identity.well-formed`, `cawg.x509.credential.untrusted`, and `cawg.identity.credential_revoked` when that leaf decodes as an X.509 certificate. Other statuses and ICA statuses omit it. An untrusted terminal can be emitted before signature validation, so its digest does not attribute the assertion to the certificate holder. A consumer MUST require a correlated `cawg.x509.signature.validated` for the same assertion `url` before using the digest for actor attribution or as a known-actor key.

Terminal X.509 identity statuses use `certificate_trusted` for the certificate chain's trust outcome: `true` on `cawg.identity.trusted` and on `cawg.identity.credential_revoked` when `chain_trusted` is true, and `false` on `cawg.identity.well-formed`. The false value means no CAWG trust material was configured, not that an evaluated chain was rejected. A true value on a revoked failure does not mean the credential is current or valid; callers MUST branch on `code`. Configured-untrusted, CA-revoked untrusted, and anchorless revoked statuses disclose no subject fields or `certificate_trusted`.

A `cawg.identity.credential_revoked` failure carries `trust_source`, `anchor_fingerprint`, and `chain_trusted`. The last field is true only when a configured anchor or allowed certificate accepted the chain. It is false, and the anchor fingerprint is null, for anchorless `document_signing` acceptance. Every CA-revoked `cawg.x509.credential.untrusted` failure carries `reason`, `chain_trusted`, and `revocation_status`. Configured-untrusted and no-root identities may carry authenticated offline `revocation_status` evidence with `chain_trusted: false`, but never emit `credential_revoked`; configured-untrusted credentials preserve their trust-failure reason, while verified no-root CA revocation uses `reason: "ca_revoked"`. Absent means no evidence, not failure.

Callers should branch on `code`, not `explanation`. Explanations are for people and may improve without a schema bump.

A success status proves only its named check. `claimSignature.validated` does not imply signer trust. `assertion.dataHash.match` does not imply that all expected ingredients were declared.

For unstructured text under the 2.2 and 2.4 rules, `assertion.dataHash.match` means one signed exclusion starts at the text wrapper and ends on a selector boundary inside its padding: after the manifest store and no later than `3 + (13 + manifestLength) * 4 + 6` UTF-8 bytes from the start, whatever the padding byte values. The `0x00` and `0x10` padding C2PA 2.5 prescribes therefore verifies under the default policy. The public 2.2 policy refuses `text/plain`, which C2PA 2.2 does not list, so in public reports this rule applies under the default and explicit 2.4 policies. Under 2.5 the exclusion must cover the whole selector run. An exclusion that matches no wrapper is `assertion.dataHash.malformed` or `assertion.dataHash.mismatch`.

CAWG identity statuses (`cawg.identity.*`, `cawg.x509.*`, `cawg.ica.*`) are assertion-scoped: they report the identity assertion's own verdict and never change `integrity` or `validation_state`. A tampered identity assertion still fails the manifest through the C2PA-level `assertion.hashedURI.mismatch`. Their `url` is the identity assertion's label, such as `cawg.identity` or `cawg.identity__1`, because CAWG Identity 1.3 requires it; C2PA statuses keep the JUMBF URI shown above.

For eligible terminal X.509 outcomes, `details.subject_organization` and `details.subject_common_name` contain the first matching certificate-subject O and CN values, respectively. They appear on trusted and well-formed statuses, and on `cawg.identity.credential_revoked` only when `chain_trusted` is true. If that first match is unusable, the field is omitted; the decoder never falls back to a later matching attribute. Each optional string is valid UTF-8, at most 256 bytes, and has C0 controls, DEL and C1 (U+007F-U+009F), and display-affecting bidirectional and invisible controls removed. A consumer MUST match the active manifest and the exact identity label in `url`, apply same-label failure precedence, escape the text, and render it with bidirectional isolation. It MUST NOT pair a subject from `cawg.identity` with the roles or verdict for `cawg.identity__1`. The strings are display evidence, not stable identifiers. A consumer may attribute them to a chain-trusted credential only when `certificate_trusted` is true, while still presenting the terminal status, including revocation.

`signature_info.common_name` and `signature_info.issuer` use the same bounded sanitizer. Unsupported legacy directory-string encodings are omitted instead of being converted lossily. In particular, `der` 0.7.10 rejects UniversalString while parsing the certificate, so no UniversalString subject value reaches the sanitizer or report.

Extension codes use the `com.encypher.` prefix, as C2PA 2.4 requires of codes outside the registry. They mark outcomes the registry does not name, so a consumer can tell them apart from registered results:

| Code | Bucket | Meaning |
|---|---|---|
| `com.encypher.claim.specVersionNotSemver` | informational | `claim_generator_info.specVersion` is not a SemVer string. Strict mode reports `claim.malformed` instead. |
| `com.encypher.timestamp.v1SignatureUnbound` | informational | A trusted `sigTst` (v1) token established signing time; its imprint covers the claim but not the signature value. |
| `com.encypher.bmffHash.fragmentsNotEvaluated` | informational | The BMFF hash binds a fragment Merkle tree, but no fragments were supplied, so none were checked. |
| `com.encypher.assertion.boxesHash.unevaluated` | failure | A general box hash is the binding, but the container has no C2PA box convention the verifier can evaluate. It fails closed and is never reported as a match. |
| `com.encypher.cawg.legacyProfile` | informational | The identity signature verifies over the CAWG 1.1 field order, not CAWG Identity 1.3 deterministic CBOR. Strict mode reports `cawg.x509.signature.mismatch` instead. |
| `com.encypher.claim.generatorInfoMissing` | informational | A v1 claim carries `claim_generator` but no `claim_generator_info`. Strict mode reports `claim.malformed`. |
| `com.encypher.ingredient.legacyClaimHash` | informational | A legacy `c2pa_manifest` ingredient link matched the C2PA 1.0 hash over the ingredient's claim bytes. Default posture only. |
| `com.encypher.resource.graphLimitExceeded` | informational | Recursive ingredient and reference validation reached its depth, node, reference, or byte ceiling. Never affects validity. |
| `com.encypher.assertion.boxesHash.overlappingRestartSegments` | informational | A JPEG box hash matched the overlapping restart layout c2pa-rs writes rather than the C2PA 2.4 layout. Default posture only. |
| `com.encypher.manifest.png.caBXAfterIDAT` | informational | Regular 2.5 posture only: the PNG's only `caBX` chunk follows the `IDAT` chunks. C2PA 2.5 requires claim generators to place it first; 2.4 only recommended it. Never changes `validation_state` or `integrity`. Strict 2.5 reports `general.error` instead; 2.2 and 2.4 report nothing. |
| `com.encypher.cawg.metadata.invalid`, `com.encypher.cawg.trainingMining.invalid` | failure (assertion-scoped) | The CAWG metadata or training-and-mining assertion is malformed. Never changes C2PA integrity. |
| `com.encypher.cawg.trainingMining.effectiveUse` | informational | `details.entries` maps each standard use to `declaredUse`, `effectiveUse`, and any `constraintInfo`. |
| `com.encypher.cawg.x509.ocsp.outsideWindow` | informational | A signed OCSP response about the identity certificate did not cover the effective validation instant under CAWG's open interval. |
| `com.encypher.cawg.x509.ocsp.unusableResponse` | informational | OCSP response bytes arrived for the identity certificate but were malformed, unauthorized, oversized, or about another certificate. |
| `com.encypher.cawg.x509.time_of_signing.afterTimestamp` | informational | The protected identity `iat` is inside the certificate chain validity window but later than the trusted time stamp. |
| `com.encypher.ocsp.conflictingRevokedResponse` | informational | Strict mode only: a qualifying `good` OCSP response outranked a stapled `revoked` one. |
| `com.encypher.conformance.trustedTimeStampMissing` | failure | Strict mode only: the Conformance Program requires a trusted timestamp. |
| `com.encypher.conformance.revocationInformationMissing` | failure | Strict mode only: the Conformance Program requires usable revocation information. The default posture reports `signingCredential.ocsp.skipped`. |
| `com.encypher.conformance.outOfScope` | informational | Strict mode only: the asset's MIME type is outside the Conformance Program scope for the target spec version. |
| `com.encypher.conformance.specVersionNonConformant` | failure | Strict mode only: the manifest does not conform to the target spec version, for example a v1 claim under a 2.4 target. |

CAWG X.509 identity signatures report the registered `cawg.x509.*` codes from the CAWG Identity 1.3 status-code table: `algorithm.unsupported`, `credential.trusted` / `credential.untrusted`, `signature.validated` / `signature.mismatch`, `signature.inside_validity` / `signature.outside_validity`, `time_stamp.trusted` / `.validated` / `.malformed` / `.mismatch` / `.untrusted` / `.outside_validity` / `.credential_invalid`, `time_of_signing.inside_validity` / `.outside_validity`, and `ocsp.not_revoked` / `ocsp.skipped`. Credential trust is resolved before signature validation, chain validity is checked before revocation, and online OCSP runs only after the applicable trust, signature, and validity gates. A chain accepted at the trust step emits `credential.trusted`; verified CA revocation later emits `credential.untrusted` for the same assertion, and consumers must treat the failure as decisive. A trusted, signature-validated identity leaf whose verified status is revoked is `cawg.identity.credential_revoked`; an untrusted or no-root chain never emits that actor status. An identity credential that can only be validated over the network is `cawg.identity.network_traffic_blocked`.

`cawg.ica.verified_identities.invalid` carries `details.invalid_entries`, one `{index, field}` object per rejected `verifiedIdentities` entry, because the status code alone cannot say which entry failed. `index` is the entry's zero-based position and `field` is the property that broke a CAWG Identity 1.3 condition, such as `verifiedAt`, `provider.name`, or `uri`; `entry` means the item is not an object.

`cawg.ica.invalid_verifiable_credential` carries `details: {"reason": "unsupported_context", "contexts": [...]}` when the credential uses a JSON-LD context outside the four the verifier pins (VC v1, VC v2, CAWG ICA 1.1, and W3C Bitstring Status List v1). `contexts` contains only the first offending value: an unpinned URL, `"<inline>"` for an object item, or `"<embedded>"` for an `@context` inside the body. Other `invalid_verifiable_credential` results carry no `details`.

Live-stream reports use the registered `livevideo.*` codes. Supplying fragments that no binding in the active manifest covers is `livevideo.segment.invalid`, with `integrity: invalid` and `hard_binding: mismatch`.

`validation_results` may also carry `ingredientDeltas`, a list of `{ingredientAssertionURI, validationDeltas{success, informational, failure}}` produced by recursive ingredient validation (at most 16 edges and 64 manifests). Ingredient bytes are not present, so an ingredient's hard binding is not evaluated; its claim, claim signature, bindings, and links are. Entries the signer recorded but this run did not re-derive carry `details.source = "recorded"`. Ingredient results never change the active verdict.

A report for an asset whose manifest is only referenced by URL carries `manifest.inaccessible` with `details.remote_manifest_uri` and `details.declared_in`.

## Consumer guidance

- Gate tamper detection on `integrity` and inspect `validation_results.failure`.
- Gate organizational trust on `trust.status` under trust material you control.
- Preserve unknown fields when storing or forwarding reports.
- Record `schema_version`, `profile`, and `validation_time` with any downstream decision.
- Do not treat `policy: null` or `managed_receipt: null` as failure. Those axes are outside the public SDK.
