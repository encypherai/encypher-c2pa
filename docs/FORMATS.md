# Format coverage

Run `encypher-c2pa formats --spec <2.2|2.4|2.5>` to read the canonical MIME inventory for a policy. Omitting `--spec` selects 2.4.

## Policy support matrix

| Policy | Canonical embedded-reader MIME names | Selection and scope |
|---|---:|---|
| C2PA 2.2 | 18 | Explicit `--spec 2.2`; retained older policy |
| C2PA 2.4 | 73 | Default or explicit `--spec 2.4`; inventories below |
| C2PA 2.5 | 99 | Explicit `--spec 2.5`; additional carriers and limitations below |

These counts describe the concrete names returned by the CLI, not aliases, detached-only media, or every member of an open MIME family. They are verification capabilities, not signing support or Conformance Program certification. An unknown type has no implied embedded carrier.

The following category lists describe the default 2.4 policy. Use the versioned CLI inventory for 2.2 and 2.5.

## Images

`image/avif`, `image/gif`, `image/heic`, `image/heic-sequence`, `image/heif`, `image/heif-sequence`, `image/jpeg`, `image/jxl`, `image/png`, `image/svg+xml`, `image/tiff`, `image/webp`, `image/x-adobe-dng`

## Video and audio

`application/mp4`, `video/mp4`, `video/quicktime`, `video/x-m4v`, `video/x-msvideo`, `audio/flac`, `audio/mp4`, `audio/mpeg`, `audio/ogg`, `audio/wav`

## Documents and archives

`application/epub+zip`, `application/oxps`, `application/pdf`, `application/vnd.ms-excel.sheet.binary.macroenabled.12`, `application/vnd.ms-excel.sheet.macroenabled.12`, `application/vnd.ms-excel.template.macroenabled.12`, `application/vnd.ms-powerpoint.presentation.macroenabled.12`, `application/vnd.ms-powerpoint.slideshow.macroenabled.12`, `application/vnd.ms-powerpoint.template.macroenabled.12`, `application/vnd.ms-visio.drawing`, `application/vnd.ms-visio.drawing.macroenabled.12`, `application/vnd.ms-visio.stencil`, `application/vnd.ms-visio.stencil.macroenabled.12`, `application/vnd.ms-visio.template`, `application/vnd.ms-visio.template.macroenabled.12`, `application/vnd.ms-word.document.macroenabled.12`, `application/vnd.ms-word.template.macroenabled.12`, `application/vnd.ms-xpsdocument`, `application/vnd.oasis.opendocument.graphics`, `application/vnd.oasis.opendocument.presentation`, `application/vnd.oasis.opendocument.spreadsheet`, `application/vnd.oasis.opendocument.text`, `application/vnd.openxmlformats-officedocument.presentationml.presentation`, `application/vnd.openxmlformats-officedocument.presentationml.slideshow`, `application/vnd.openxmlformats-officedocument.presentationml.template`, `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`, `application/vnd.openxmlformats-officedocument.spreadsheetml.template`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document`, `application/vnd.openxmlformats-officedocument.wordprocessingml.template`

Generic ZIP packages also use `application/zip` and `application/x-zip-based`.

## Fonts and structured text

`application/font-sfnt`, `application/javascript`, `application/json`, `application/toml`, `application/xhtml+xml`, `application/xml`, `application/yaml`, `application/x-font-ttf`, `font/otf`, `font/sfnt`, `font/ttf`, `text/css`, `text/csv`, `text/html`, `text/markdown`, `text/plain`, `text/tab-separated-values`, `text/x-python`, `text/xml`

## Detached-only media

`verify_with_manifest_store` also accepts `video/webm`, `audio/webm`, `image/x-icon`, `image/vnd.microsoft.icon`, `image/bmp`, raw ADTS `audio/aac`, `font/woff`, and `font/woff2`. The caller supplies the manifest store separately; these formats do not gain an embedded carrier or automatic manifest discovery.

The verifier checks the MIME against a bounded file signature, then requires a whole-file `c2pa.hash.data` binding with no exclusions. Claim signatures, ingredient assertions, trust and identity use the normal validation pipeline. The signature check is not a full container or playback check. An MP4-family file labelled `audio/aac` still uses BMFF verification.

Designated detached media and eligible unknown 2.5 types both require whole-file binding without exclusions. A multi-asset fallback cannot rescue a failed primary binding for either kind.

## What coverage means

A listed MIME type has a container reader and a C2PA hard-binding path in this build. The exact binding depends on the format:

- JPEG APP11 and PNG/WebP/TIFF-family manifest carriers, TIFF covering both classic TIFF and BigTIFF;
- ISO BMFF box hashing for MP4, MOV, HEIF, HEIC, AVIF, M4A, and related formats, plus C2PA A.5.4 Merkle verification for fragmented fMP4 and CMAF streams;
- RIFF and chunk hashing for WAV and AVI;
- native carriers for FLAC, MP3, GIF, SVG, JPEG XL, PDF, fonts, and EPUB;
- ZIP package processing for office documents;
- standardized structured-text carriers.

Coverage does not promise recovery from arbitrary container corruption. Unsupported variants return a typed error or a failed validation status. The engine never accepts a format by extension alone: callers provide a MIME type, and file helpers use an extension only to select that MIME type.

`image/tiff` and `image/x-adobe-dng` cover classic TIFF (magic 42) and BigTIFF (magic 43, 8-byte offsets, 20-byte IFD entries, 8-byte entry counts) in both byte orders. The manifest store is read from IFD tag 52545 with tag type UNDEFINED, in either placement the specification allows: the dedicated last IFD of C2PA 2.2 A.3.5, and the single-page in-IFD form C2PA 2.4 A.3.6 adds. A differently typed tag 52545 entry, a cyclic or overlapping IFD chain, an IFD pointed inside the fixed header, and a directory larger than the verifier's budget are all refused rather than read.

Fragmented verification takes the signed initialization segment and the media segments available, in playback order. Missing trailing segments are not a failure; an unsignalled gap or reordering inside the supplied run is `assertion.bmffHash.mismatch`, unless the caller marks the jump with `expected_seek_positions`. Both fMP4 and CMAF use `video/mp4`; they are verification modes, not additional MIME types. Supplied segments that no binding covers fail verification.

Live streams signed under C2PA 2.4 are verified with the stream entry points (`verify_stream`, `--encapsulation`). Both methods are covered: `verifiable-segment-info`, where session keys in the initialization manifest authenticate each segment's signed segment information, and `per-segment`, where each segment carries a manifest chained to the one before it. The declared encapsulation is checked against the brands in the segment bytes. Session-key windows are checked at the validation time, or at one caller-supplied trusted presentation time per segment (`stream_presentation_times`, `--stream-presentation-time`), with sequence continuity enforced across segments signed under different keys.

Any carrier may hold a Brotli-compressed manifest store (`brob`), which is expanded under a size bound before validation, and an update manifest (`c2um`), which inherits its hard binding from the first standard manifest in its authenticated parent chain.

PDF discovery resolves the document catalog through classic trailers and through PDF 1.5 cross-reference streams, with bounded parsing that fails closed on a malformed stream. PDF incremental history is followed through the classic cross-reference `/Prev` chain. Each manifest store is validated against the file as it stood at the update section that introduced it. A cross-reference stream, or a chain that cannot be inventoried, is recorded in the report as history the verifier could not inspect; it does not overturn the verdict on the newest readable store.

Format-specific rules the verifier applies:

- JPEG box hashes assign each restart marker the entropy data after it, per C2PA 2.4; the default posture also accepts the overlapping layout c2pa-rs writes.
- A manifest referenced from XMP `dcterms:provenance` is reported, and fetched only when online checks are allowed; XMP is read from each format's standard location.
- General box hash covers JPEG, PNG, JPEG XL, fonts, GIF, RIFF (WAV, WebP, AVI), and Ogg, following the per-format rules in C2PA 2.4. A box hash on any other container cannot be evaluated and fails closed with `com.encypher.assertion.boxesHash.unevaluated`.
- A data-hash exclusion that covers the manifest carrier may contain only the store and zeroed padding, except text wrappers, below. For JPEG the excluded length must equal the total length of the C2PA APP11 segments.
- BMFF files are read by `box_purpose`: an `update` store appended as the last box is the active manifest store, with the `original` store behind it.
- Font manifests are read through the C2PA font table record. A table that carries only a remote manifest URI reports `manifest.inaccessible` with the URI unless online checks are allowed, in which case the store is fetched and verified.
- Unstructured text is hashed as C2PA 2.4 specifies: the wrapper bytes are removed, the remainder is NFC-normalized, and the UTF-8 bytes are hashed.
- Unstructured-text wrapper range under the default and 2.4 policies (the 2.2 policy does not list `text/plain`): the signed exclusion decides where the wrapper ends. It must start at the wrapper's U+FEFF and end on a selector boundary between the end of the manifest store and the end of the selector run, no later than `3 + (13 + manifestLength) * 4 + 6` UTF-8 bytes from the start. Padding selectors may carry any byte value. C2PA 2.2 and 2.4 define no padding field, and their "any appropriate padding" in a data-hash exclusion is read as any selector value inside that length; C2PA 2.5 pads with `0x00` then `0x10`. An exclusion that ends inside a selector or past that length matches no wrapper and fails, and the matching exclusion must belong to the first wrapper, from which the manifest store is read. Selectors outside the wrapper's exclusion are hashed unless another exclusion covers them. When update manifests have grown the store, the wrapper exclusion is resized first to the end of the `0x00`/`0xFF` padding after the manifest. Only if that binding fails is it resized once more, to the wrapper padded to exactly the padded-wrapper length, and that plan stands only when every exclusion after the store's, which the resize shifts, still covers nothing but variation selectors. No other end is tried.
- A collection hash requires every listed member; unlisted files are allowed. For ZIP packages the central-directory hash still detects files added after signing.
- Under `strict_conformance`, carrier placement is also checked: the GIF block before the first image descriptor, the TIFF entry in the last main IFD, the SVG element under the root `metadata` element, and the BMFF store box after `ftyp` and before `moov` and `mdat`.

### C2PA 2.5 policy (`spec_version: "2.5"`)

The 2.5 policy reads the carriers 2.5 adds: Standard MIDI Files (`audio/midi`, sole/last/first track by SMF format, `FF 7F 00 43 32` event), standalone TTML (`application/ttml+xml`, namespace-matched `/tt:tt/tt:head/tt:metadata/c2pa:manifest`), ONNX (`application/onnx`, `metadata_props` `c2pa:manifest` value), SafeTensors (`application/safetensors`, `__metadata__.c2pa:manifest` value), Parquet (`application/vnd.apache.parquet`, footer `key_value_metadata`; encrypted-footer files carry none), BlockFact (`image/vnd.blockfact.facti`, `audio/vnd.blockfact.facta`, `video/vnd.blockfact.factv`, `C2PA` extension block), WARC (`application/warc`, collection binding by `WARC-Record-ID`), append-only text and JSON Lines checkpoints (`c2pa.hash.segment`, including the predecessor chain), WebVTT (`text/vtt`) and every other `text/*` structured-text type. A duplicate carrier in any of these locates no manifest. MIDI, ONNX, SafeTensors and JSONL have no registered media type; the spellings above are this SDK's non-normative choice.

Generic XML-comment embedding is unsupported under 2.5 for every XML-derived type without a dedicated carrier (XML, XHTML, RSS, Atom): its armor contains `--`, which XML forbids inside comments ([upstream issue 2590](https://github.com/c2pa-org/specs-core/issues/2590)). Separately supplied manifest stores remain readable for those types; eligible unknown media types use opaque whole-file bindings. Designated detached media still require valid file signatures.

E-RTMP uses `verify_ertmp` or `verify_ertmp_with_options` with caller-supplied audio/video track events, including codec configuration, frames and named metadata. It validates segment signatures, continuity and manifest refreshes without treating the transport as a file MIME. The API does not invent the audio metadata packet assignment missing from the referenced transport specification.

Rust callers can decode complete FLV files with `ertmp_input_from_flv` or
post-handshake publisher-to-server RTMP chunk traces with
`ertmp_input_from_rtmp_connections`, then pass the result's `.input` to the verifier.
Each RTMP connection supplies its own capability context and initial chunk size.
Those values are caller assertions, not authenticated negotiation evidence.
The adapters bound total wire bytes, in-flight message bytes, active chunk
streams, event count and owned event payloads. They preserve globally unique
`(mediaType, trackId)` pairs across message streams and reject conflicting use.
No transport encoder or manifest writer is part of the public API.
The result's index-aligned `.event_contexts` retains source message-stream IDs,
codec FourCCs and multitrack framing. FLV has no RTMP message-stream identity,
so its contexts report no such ID. Reconnect events have no media context.
The pinned transport specification has no audio Metadata packet assignment.
Consequently, these wire adapters cannot supply closing SegmentInfo for audio
tracks; audio wire frames cannot establish a complete valid stream. The
normalized event API can verify caller-supplied audio metadata independently
of an unresolved wire packet assignment.

WARC uses `c2pa.hash.collection.data` for both embedded and separately supplied stores. Detached verification permits zero in-band C2PA records; it does not substitute a whole-file data hash. Both paths enforce record-ID bijection and bounded decompression, and hash the complete uncompressed records. Recompressing unchanged records preserves the binding.

Exact 2.5 also reads these existing standard-carrier spellings, without expanding the frozen 2.2 or 2.4 MIME sets:

- ZIP packages: `application/vnd.apple.keynote`, `application/vnd.apple.pages`, `application/vnd.apple.numbers`, `application/x-krita`, `image/openraster`, `application/vnd.adobe.indesign-idml-package`, `application/vnd.google-earth.kmz` and `model/3mf`.
- OpenDocument: valid `application/vnd.oasis.opendocument.*` family members use the ZIP reader, including subtypes beyond the four names in the 2.4 list.
- Generic containers: `image/x-tiff-based`, `image/x-riff-based`, `video/x-riff-based`, `audio/x-riff-based` and `video/x-bmff-based`.

`supported_mime_types_for(Some("2.5"))` enumerates concrete names, not every member of an open MIME family. These routes still require valid carrier bytes. An arbitrary unknown MIME has no invented embedded carrier; use a separately supplied manifest and the 2.5 raw-byte binding path.

- Unstructured text: any trailing padding byte is admitted and the whole variation-selector run is the wrapper's byte range, with no maximum length. A candidate that does not decode is ignored, and zero or several valid wrappers locate no manifest instead of reporting `manifest.text.*`.
- Detached text: hash the supplied asset's exact bytes. Embedded-wrapper exclusions and NFC normalization do not apply to a separately supplied manifest store.
- Structured text: one `BEGIN`/`END` pair, reference trimmed of space, tab, CR and LF only, and only a valid `data:application/c2pa;base64,` reference embeds a store. Anything else locates no manifest instead of reporting `manifest.structuredText.*`.
- HTML: only elements inside `head` count; more than one there locates no manifest.
- Placement checked in the regular 2.5 posture: the BMFF manifest box after `ftyp` and before the first `mdat`/`moov` or adjacent to `moov` (an `update` box last), and the TIFF entry in the first or last IFD. A violation reports `general.error`.
- PNG `caBX` before the first `IDAT`: 2.5 makes this a "shall" for claim generators, where 2.4 only recommended it, and names no validation step or status code for it. In the regular 2.5 posture a PNG whose only `caBX` chunk follows `IDAT` keeps the verdict and adds the informational `com.encypher.manifest.png.caBXAfterIDAT`. Strict 2.5 reports `general.error`, and so does the regular posture when the PNG carries more than one `caBX` chunk and one of them follows `IDAT`, or when a `caBX` chunk sits between `IDAT` chunks. The 2.2 and 2.4 policies accept either position.
- BMFF: excluding `ftyp` becomes an optional exclusion (`assertion.bmffHash.additionalExclusionsPresent`), and a fragmented hash carrying both `hash` and `merkle` is `assertion.bmffHash.malformed`.
- ZIP: bounded single-disk ZIP64 archives are read, including their extended-information fields, 64-bit data descriptors, and ZIP64 end records. Only exact `spec_version: "2.5"` admits ZIP64; the 2.2 and 2.4 policies and versionless format helpers retain their prior ZIP32-only behavior.
- An unreadable manifest store reports `manifest.inaccessible.malformed`.

## Test fixtures

`tests/fixtures/signed_test.jpg` and `signed_test.mp4` exercise the public report contract, together with `signed_bigtiff_le_single_page.tif` (C2PA 2.4 A.3.6, the entry inside the single main IFD) and `signed_bigtiff_be_multi_page.tif` (2.2 A.3.5, a big-endian multi-page asset with a dedicated last IFD). The deeper engine suite covers format extraction, claim parsing, signature algorithms, data hash, BMFF hash, boxes hash, collection hash, multipart bindings, ingredients, trust, OCSP, and malformed input boundaries.
