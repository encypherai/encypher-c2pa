// Copyright 2026 Encypher Corporation
// SPDX-License-Identifier: Apache-2.0

//! `VerifyOptions::spec_version` selects the validation policy without
//! drifting the default.

use std::path::Path;

use encypher_c2pa::{
    detached_manifest_evidence, detached_manifest_evidence_with_options, supported_mime_types_for,
    verify_with_options, Error, VerifyOptions, C2PA_PROFILE, C2PA_PROFILE_2_2, C2PA_PROFILE_2_5,
};

const ADDITIONAL_STANDARD_CONTAINER_MIMES: &[&str] = &[
    "application/vnd.apple.keynote",
    "application/vnd.apple.pages",
    "application/vnd.apple.numbers",
    "application/x-krita",
    "image/openraster",
    "application/vnd.adobe.indesign-idml-package",
    "application/vnd.google-earth.kmz",
    "model/3mf",
    "image/x-tiff-based",
    "image/x-riff-based",
    "video/x-riff-based",
    "audio/x-riff-based",
    "video/x-bmff-based",
];

const ADDITIONAL_STANDARD_ZIP_MIMES: &[&str] = &[
    "application/vnd.apple.keynote",
    "application/vnd.apple.pages",
    "application/vnd.apple.numbers",
    "application/x-krita",
    "image/openraster",
    "application/vnd.adobe.indesign-idml-package",
    "application/vnd.google-earth.kmz",
    "model/3mf",
    "application/vnd.oasis.opendocument.text-template",
];

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name),
    )
    .expect("fixture")
}

fn options(spec_version: Option<&str>) -> VerifyOptions {
    let mut options = VerifyOptions {
        spec_version: spec_version.map(str::to_string),
        validation_time: Some("2026-01-01T00:00:00Z".into()),
        online: Some(false),
        ..VerifyOptions::default()
    };
    options.telemetry.enabled = Some(false);
    options
}

#[test]
fn none_and_explicit_2_4_produce_identical_reports() {
    let asset = fixture("signed_test.jpg");
    let default = verify_with_options(&asset, "image/jpeg", &options(None)).unwrap();
    let explicit = verify_with_options(&asset, "image/jpeg", &options(Some("2.4"))).unwrap();
    assert_eq!(default.to_json().unwrap(), explicit.to_json().unwrap());
    assert_eq!(default.profile, C2PA_PROFILE);
    assert_eq!(
        default.manifest_report["engine_profile"]["spec_version"],
        "2.4"
    );
    // The historical ladder is unchanged: no 2.5 rung under the default.
    let rungs = default.manifest_report.to_string();
    assert!(!rungs.contains("\"version\":\"2.5\""));
}

#[test]
fn explicit_2_2_uses_its_own_policy_and_format_set() {
    let asset = fixture("signed_test.jpg");
    let report = verify_with_options(&asset, "image/jpeg", &options(Some("2.2"))).unwrap();
    assert_eq!(report.profile, C2PA_PROFILE_2_2);
    assert_eq!(
        report.manifest_report["engine_profile"]["spec_version"],
        "2.2"
    );

    let error = verify_with_options(b"plain", "text/csv", &options(Some("2.2")))
        .expect_err("text/csv entered the registered format set after 2.2");
    assert_eq!(error.code(), "unsupported_mime");
    let accepted = verify_with_options(b"plain", "text/csv", &options(Some("2.4"))).unwrap();
    assert!(!accepted.present);
}

#[test]
fn mime_capabilities_follow_the_selected_policy() {
    let v22 = supported_mime_types_for(Some("2.2")).unwrap();
    let v24 = supported_mime_types_for(Some("2.4")).unwrap();
    let v25 = supported_mime_types_for(Some("2.5")).unwrap();
    assert!(v22.contains(&"image/jpeg"));
    assert!(!v22.contains(&"text/csv"));
    assert!(v24.contains(&"text/csv"));
    assert!(v25.contains(&"image/jpeg"));
    assert!(v25.contains(&"application/warc"));
    for mime in ADDITIONAL_STANDARD_CONTAINER_MIMES {
        assert!(!v24.contains(mime), "{mime} changed the frozen 2.4 list");
        assert!(
            v25.contains(mime),
            "{mime} missing from the 2.5 reader list"
        );
    }
    assert!(supported_mime_types_for(Some("2.6")).is_err());
}

#[test]
fn exact_2_5_reads_every_additional_standard_zip_mime_without_changing_2_4() {
    let asset = fixture("signed_generic.zip");
    for mime in ADDITIONAL_STANDARD_ZIP_MIMES {
        let report = verify_with_options(&asset, mime, &options(Some("2.5")))
            .unwrap_or_else(|error| panic!("{mime}: {error}"));
        assert!(report.present, "{mime}: embedded manifest was not read");

        let error = verify_with_options(&asset, mime, &options(Some("2.4")))
            .expect_err("the frozen 2.4 public MIME surface must not expand");
        assert_eq!(error.code(), "unsupported_mime", "{mime}");
    }
}

#[test]
fn explicit_2_5_reaches_kernel_and_report() {
    let asset = fixture("signed_test.jpg");
    let report = verify_with_options(&asset, "image/jpeg", &options(Some("2.5"))).unwrap();
    assert_eq!(report.profile, C2PA_PROFILE_2_5);
    assert_eq!(
        report.manifest_report["engine_profile"]["spec_version"],
        "2.5"
    );
    assert_eq!(
        report.manifest_report["engine_profile"]["operating_mode"],
        "regular"
    );
}

#[test]
fn unknown_and_unsupported_selections_fail_closed() {
    for (spec, strict) in [("2.6", false), ("2.4.0", false), ("", false)] {
        let mut options = options(Some(spec));
        options.strict_conformance = strict;
        let error = options.validate().expect_err("selection must be refused");
        assert!(
            matches!(error, Error::UnsupportedSpecVersion(_)),
            "{spec:?}"
        );
        assert_eq!(error.code(), "unsupported_spec_version");
        // Refused before the asset is parsed, whatever the bytes are.
        let error = verify_with_options(b"not an asset", "image/jpeg", &options).unwrap_err();
        assert_eq!(error.code(), "unsupported_spec_version");
        let error =
            encypher_c2pa::verify_with_manifest_store(b"not an asset", b"", "image/jpeg", &options)
                .unwrap_err();
        assert_eq!(error.code(), "unsupported_spec_version");
    }
}

#[test]
fn detached_evidence_default_is_the_2_4_locator() {
    let asset = fixture("signed_test.jpg");
    let legacy = detached_manifest_evidence(&asset, "image/jpeg").unwrap();
    let explicit =
        detached_manifest_evidence_with_options(&asset, "image/jpeg", &options(Some("2.4")))
            .unwrap();
    assert_eq!(legacy, explicit);
    let proposed =
        detached_manifest_evidence_with_options(&asset, "image/jpeg", &options(Some("2.5")))
            .unwrap();
    // JPEG locates its store identically in both revisions.
    assert_eq!(legacy, proposed);
}

#[test]
fn unresolved_xml_comment_carriage_is_not_admitted_as_2_5() {
    for mime in ["application/xml", "text/xml"] {
        let error = verify_with_options(b"<root/>", mime, &options(Some("2.5")))
            .expect_err("the draft XML-comment carrier is not well formed");
        assert_eq!(error.code(), "unsupported_mime");
        let legacy = verify_with_options(b"<root/>", mime, &options(Some("2.4"))).unwrap();
        let default = verify_with_options(b"<root/>", mime, &options(None)).unwrap();
        assert_eq!(legacy.to_json().unwrap(), default.to_json().unwrap());
        let error =
            detached_manifest_evidence_with_options(b"<root/>", mime, &options(Some("2.5")))
                .unwrap_err();
        assert_eq!(error.code(), "unsupported_mime");
    }
}

fn workspace_file(relative: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)).expect("fixture")
}

fn codes(bucket: &[encypher_c2pa::VerificationStatus]) -> Vec<&str> {
    bucket.iter().map(|status| status.code.as_str()).collect()
}

/// Text signed by contentauth c2pa-rs with `0x10` padding (C2PA 2.5 A.8.5.2)
/// verifies under the default and every policy that reads `text/plain`.
/// `text/plain` is outside the 2.2 MIME set, so 2.2 refuses the type itself.
#[test]
fn c2pa_rs_text_with_0x10_padding_verifies_under_every_text_policy() {
    let asset =
        workspace_file("src/c2pa-validate/tests/fixtures/c2pa-rs-text/unstructured_pad0x10.txt");
    for spec in [None, Some("2.4"), Some("2.5")] {
        let report = verify_with_options(&asset, "text/plain", &options(spec)).unwrap();
        assert!(report.present, "{spec:?}");
        assert_eq!(
            report.integrity, "valid",
            "{spec:?}: {:?}",
            report.validation_results.failure
        );
        assert_eq!(report.hard_binding, "match", "{spec:?}");
        assert_eq!(report.validation_state, "Valid", "{spec:?}");
    }
    let error = verify_with_options(&asset, "text/plain", &options(Some("2.2"))).unwrap_err();
    assert_eq!(error.code(), "unsupported_mime");
}

/// The status the regular 2.5 posture reports for a PNG whose `caBX` chunk
/// follows its `IDAT` chunks.
const PNG_CABX_AFTER_IDAT: &str = "com.encypher.manifest.png.caBXAfterIDAT";

/// An Encypher-signed PNG from the CAWG corpus, written by the 2.4 writer
/// with `caBX` after `IDAT`, verified with the corpus's own claim allow list
/// at its fixed validation time.
fn late_cabx_png_options(spec: Option<&str>, strict: bool) -> (Vec<u8>, VerifyOptions) {
    const CORPUS: &str = "../../tests/vectors/cawg/generated/identity-1.2/";
    let asset = workspace_file(&format!("{CORPUS}assets/x509-es256-png.png"));
    let mut options = options(spec);
    options.strict_conformance = strict;
    options.no_default_trust = true;
    options.validation_time = Some("2026-08-06T00:00:00Z".into());
    options.allowed_list_pem = Some(
        String::from_utf8(workspace_file(&format!("{CORPUS}trust/claim-allowed.pem"))).unwrap(),
    );
    (asset, options)
}

fn chunk_types(png: &[u8]) -> Vec<String> {
    let mut types = Vec::new();
    let mut at = 8;
    while at + 8 <= png.len() {
        let length = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        types.push(String::from_utf8_lossy(&png[at + 4..at + 8]).into_owned());
        at += 12 + length;
    }
    types
}

#[test]
fn png_cabx_after_idat_is_informational_in_regular_2_5_and_a_failure_in_strict_2_5() {
    let (asset, regular) = late_cabx_png_options(Some("2.5"), false);
    let types = chunk_types(&asset);
    let idat = types.iter().position(|kind| kind == "IDAT").unwrap();
    let cabx = types.iter().position(|kind| kind == "caBX").unwrap();
    assert!(
        cabx > idat,
        "the fixture carries caBX after IDAT: {types:?}"
    );

    let report = verify_with_options(&asset, "image/png", &regular).unwrap();
    assert_eq!(report.profile, C2PA_PROFILE_2_5);
    assert_eq!(
        report.validation_state, "Trusted",
        "{:?}",
        report.validation_results.failure
    );
    assert_eq!(report.integrity, "valid");
    assert!(codes(&report.validation_results.informational).contains(&PNG_CABX_AFTER_IDAT));
    assert!(!codes(&report.validation_results.failure).contains(&"general.error"));
    assert_eq!(
        report.manifest_report["validation_results"]["activeManifest"]["informational"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|status| status["code"] == PNG_CABX_AFTER_IDAT)
            .count(),
        1,
        "the reader report carries the status once"
    );

    let (asset, strict) = late_cabx_png_options(Some("2.5"), true);
    let report = verify_with_options(&asset, "image/png", &strict).unwrap();
    assert_eq!(report.validation_state, "Invalid");
    assert_eq!(report.integrity, "invalid");
    let failure = &report.validation_results.failure;
    assert!(
        failure.iter().any(|status| status.code == "general.error"
            && status.explanation == "PNG caBX chunk does not precede the IDAT chunks"),
        "{failure:?}"
    );
    assert!(!codes(&report.validation_results.informational).contains(&PNG_CABX_AFTER_IDAT));
}

#[test]
fn png_cabx_after_idat_is_unchanged_under_2_4() {
    let (asset, default) = late_cabx_png_options(None, false);
    let (_, explicit) = late_cabx_png_options(Some("2.4"), false);
    let report = verify_with_options(&asset, "image/png", &default).unwrap();
    let explicit = verify_with_options(&asset, "image/png", &explicit).unwrap();
    assert_eq!(report.to_json().unwrap(), explicit.to_json().unwrap());
    assert_eq!(
        report.validation_state, "Trusted",
        "{:?}",
        report.validation_results.failure
    );
    assert!(!codes(&report.validation_results.informational).contains(&PNG_CABX_AFTER_IDAT));

    for spec in [None, Some("2.2")] {
        let (_, strict) = late_cabx_png_options(spec, true);
        let report = verify_with_options(&asset, "image/png", &strict).unwrap();
        assert!(
            !report
                .validation_results
                .failure
                .iter()
                .any(|status| status.explanation
                    == "PNG caBX chunk does not precede the IDAT chunks"),
            "{spec:?}: 2.2 and 2.4 only recommend the position"
        );
        assert!(!codes(&report.validation_results.informational).contains(&PNG_CABX_AFTER_IDAT));
    }
}

/// Each chunk of `png` as `(type, start, end)`, `end` past its CRC.
fn chunks(png: &[u8]) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut at = 8;
    while at + 8 <= png.len() {
        let length = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        let end = at + 12 + length;
        out.push((
            String::from_utf8_lossy(&png[at + 4..at + 8]).into_owned(),
            at,
            end,
        ));
        at = end;
    }
    out
}

/// Only a PNG with exactly one `caBX` chunk gets the informational downgrade.
/// A second store, right behind the first or ahead of the image data, keeps
/// the 1.10.0 `general.error` failure under regular 2.5.
#[test]
fn duplicate_png_stores_stay_a_placement_failure_under_regular_2_5() {
    let (asset, regular) = late_cabx_png_options(Some("2.5"), false);
    let layout = chunks(&asset);
    let &(_, cabx_start, cabx_end) = layout.iter().find(|(kind, ..)| kind == "caBX").unwrap();
    let &(_, idat_start, _) = layout.iter().find(|(kind, ..)| kind == "IDAT").unwrap();
    let cabx = &asset[cabx_start..cabx_end];

    let mut adjacent = asset[..cabx_end].to_vec();
    adjacent.extend_from_slice(cabx);
    adjacent.extend_from_slice(&asset[cabx_end..]);
    let mut early_and_late = asset[..idat_start].to_vec();
    early_and_late.extend_from_slice(cabx);
    early_and_late.extend_from_slice(&asset[idat_start..]);

    for (name, png) in [("adjacent", adjacent), ("early and late", early_and_late)] {
        assert_eq!(
            chunk_types(&png)
                .iter()
                .filter(|kind| *kind == "caBX")
                .count(),
            2,
            "{name}"
        );
        let report = verify_with_options(&png, "image/png", &regular).unwrap();
        assert_eq!(report.validation_state, "Invalid", "{name}");
        assert!(
            report
                .validation_results
                .failure
                .iter()
                .any(|status| status.code == "general.error"
                    && status.explanation == "PNG caBX chunk does not precede the IDAT chunks"),
            "{name}: {:?}",
            report.validation_results.failure
        );
        assert!(
            !codes(&report.validation_results.informational).contains(&PNG_CABX_AFTER_IDAT),
            "{name}"
        );
    }
}

/// A structurally broken PNG with a late `caBX` chunk is refused under regular
/// 2.5 exactly as under 2.4; the downgrade never turns it into a note.
#[test]
fn a_truncated_png_with_a_late_store_is_refused_as_under_2_4() {
    let (asset, regular) = late_cabx_png_options(Some("2.5"), false);
    let (_, default) = late_cabx_png_options(None, false);
    let truncated = &asset[..asset.len() - 2];
    let v2_5 = verify_with_options(truncated, "image/png", &regular).unwrap_err();
    let v2_4 = verify_with_options(truncated, "image/png", &default).unwrap_err();
    assert_eq!(v2_5.code(), v2_4.code());
    assert_eq!(v2_5.to_string(), v2_4.to_string());
}

/// A store between two `IDAT` chunks splits the image data PNG requires to be
/// consecutive. Regular 2.5 keeps the 1.10.0 `general.error` for it; 2.4,
/// which never checked PNG placement, is unchanged.
#[test]
fn a_store_between_idat_chunks_stays_a_placement_failure_under_regular_2_5() {
    let (asset, regular) = late_cabx_png_options(Some("2.5"), false);
    let (_, default) = late_cabx_png_options(None, false);
    let layout = chunks(&asset);
    let &(_, idat_start, idat_end) = layout.iter().find(|(kind, ..)| kind == "IDAT").unwrap();
    let &(_, _, cabx_end) = layout.iter().find(|(kind, ..)| kind == "caBX").unwrap();
    let mut interleaved = asset[..cabx_end].to_vec();
    interleaved.extend_from_slice(&asset[idat_start..idat_end]);
    interleaved.extend_from_slice(&asset[cabx_end..]);
    assert_eq!(
        chunk_types(&interleaved),
        ["IHDR", "IDAT", "caBX", "IDAT", "IEND"]
    );

    let report = verify_with_options(&interleaved, "image/png", &regular).unwrap();
    assert_eq!(report.validation_state, "Invalid");
    assert!(
        report
            .validation_results
            .failure
            .iter()
            .any(|status| status.code == "general.error"
                && status.explanation == "PNG caBX chunk does not precede the IDAT chunks"),
        "{:?}",
        report.validation_results.failure
    );
    assert!(!codes(&report.validation_results.informational).contains(&PNG_CABX_AFTER_IDAT));

    let report = verify_with_options(&interleaved, "image/png", &default).unwrap();
    assert!(
        !report
            .validation_results
            .failure
            .iter()
            .any(|status| status.code == "general.error"),
        "2.4 applies no PNG placement rule: {:?}",
        report.validation_results.failure
    );
}
