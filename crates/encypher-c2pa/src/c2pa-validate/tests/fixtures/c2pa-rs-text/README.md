# c2pa-rs unstructured-text vector

`unstructured_pad0x10.txt` is a 196-byte synthetic text signed by contentauth `c2pa-rs` main at `f7f8d6884f09ce95b4a0fccf617463d7d5b639c5` (crate `c2pa` 0.93.0-dev, features `unstable_plain_text`, `unstable_structured_text`, `file_io`) through `c2pa::Builder::sign` with the settings in `sdk/tests/fixtures/test_settings.json`. That file carries the c2pa-rs PS256 test credential ("C2PA Signer", issued by "C2PA Test Intermediate Root CA", valid 2022-06-10 to 2030-08-26), which is distributed under MIT OR Apache-2.0 and protects nothing. Encypher generated the file on 2026-12-25; the text and the signing are ours, and the file is distributed under this repository's Apache-2.0 license.

The manifest store is 7724 bytes, so the padded wrapper is `3 + (13 + 7724) * 4 + 6 = 30957` bytes, which is the length of the `c2pa.hash.data` exclusion. c2pa-rs pads as C2PA 2.5 A.8.5.2 prescribes: 700 bytes of `0x00`, then 2 bytes of `0x10`.

| File | SHA-256 | Expected |
|---|---|---|
| `unstructured_pad0x10.txt` | `ba138360ac6f1de1330cc616018afbbc79bd39e0223b0ac47c2c49cd6baaff21` | Valid under the 2.2, 2.4 and 2.5 rule sets (the test credential is in no trust list). Version 1.10.0 reports `assertion.dataHash.mismatch` under its default 2.4 rules, which took only `0x00`/`0xFF` as padding. |

Manifest definition: `{"title":"interop","format":"text/plain","claim_generator_info":[{"name":"c2pa-rs interop","version":"0"}]}` with `BuilderIntent::Create(DigitalSourceType::DigitalCapture)`.
