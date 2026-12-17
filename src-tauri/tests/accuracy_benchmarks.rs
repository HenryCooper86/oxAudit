//! Cross-engine accuracy benchmark suite.
//!
//! Guards precision (true negatives / false-positive suppression) and recall
//! (true positives / deep extraction) across oxAudit's static analysis,
//! reachability, Android APK, binary/RPM NDB/container image, advisory/SCA,
//! Nuclei template, and YARA engines.

use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oxaudit_lib::advisories::matching::{record_affects, MatchNotes, Verdict};
use oxaudit_lib::advisories::versioning::{self, VersionFamily};
use oxaudit_lib::binscan::native::scan as native_binscan;
use oxaudit_lib::reachability::UsageIndex;
#[cfg(all(
    feature = "grammar-typescript",
    feature = "grammar-javascript",
    feature = "grammar-python"
))]
use oxaudit_lib::scanners;
use serde_json::json;

// ===========================================================================
// 1. Static analysis & reachability accuracy
// ===========================================================================

#[cfg(all(
    feature = "grammar-typescript",
    feature = "grammar-javascript",
    feature = "grammar-python"
))]
#[test]
fn static_analysis_typescript_scoping_sanitizers_and_python_rules() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1a. Real TypeScript TSX parsing: TP on unsanitized eval, TN on comments & JSX props
    let tsx_path = dir.path().join("Widget.tsx");
    let tsx_src = r#"
import React from "react";
interface Props { label: string; rawExpr: string; }
export const Widget: React.FC<Props> = ({ label, rawExpr }) => {
    // eval(rawExpr) — comment must never fire
    const safeLabel: string = `eval(${label})`;
    const computed = eval(rawExpr);
    return <div data-expr="eval(x)">{safeLabel}{computed}</div>;
};
"#;
    std::fs::write(&tsx_path, tsx_src).unwrap();
    let tsx_out = scanners::scan_file_with_relative_path(&tsx_path, "Widget.tsx", 512, false, true);
    let tsx_rules: Vec<&str> = tsx_out
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(
        tsx_rules.contains(&"js-eval"),
        "expected js-eval TP in .tsx, got {tsx_rules:?}"
    );
    assert_eq!(
        tsx_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "js-eval")
            .count(),
        1,
        "commented and JSX-literal eval must not double-fire"
    );

    // 1b. Function-scoped RULE_GUARDS: hardening in safe_fn must NOT suppress vuln_fn
    let scope_py = dir.path().join("scoped_guards.py");
    let scope_src = r#"
import subprocess, shlex

def safe_handler(user_arg):
    safe = shlex.quote(user_arg)
    subprocess.run("echo " + safe, shell=True)

def unsafe_handler(user_arg):
    subprocess.run("echo " + user_arg, shell=True)
"#;
    std::fs::write(&scope_py, scope_src).unwrap();
    let scope_out =
        scanners::scan_file_with_relative_path(&scope_py, "scoped_guards.py", 512, false, true);
    let cmd_findings: Vec<usize> = scope_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "py-subprocess-shell")
        .map(|f| f.line)
        .collect();
    assert!(
        cmd_findings.iter().any(|&line| line >= 8),
        "unsafe_handler must still report command injection even when safe_handler uses shlex.quote; got lines {cmd_findings:?}"
    );

    // 1c. Unconditional overwrite pruning (TN) vs conditional overwrite (TP)
    let overwrite_py = dir.path().join("overwrite.py");
    let overwrite_src = r#"
import os

def safe_overwrite(user_cmd):
    cmd = user_cmd
    cmd = "ls -la"
    os.system(cmd)

def conditional_overwrite(user_cmd, flag):
    cmd = user_cmd
    if flag:
        cmd = "ls -la"
    os.system(cmd)
"#;
    std::fs::write(&overwrite_py, overwrite_src).unwrap();
    let overwrite_out =
        scanners::scan_file_with_relative_path(&overwrite_py, "overwrite.py", 512, false, true);
    let os_sys_lines: Vec<usize> = overwrite_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "py-os-system" || f.rule_id == "py-command-injection")
        .map(|f| f.line)
        .collect();
    assert!(
        !os_sys_lines.contains(&7),
        "unconditional constant overwrite must suppress FP on line 7; got {os_sys_lines:?}"
    );
    assert!(
        os_sys_lines.contains(&13),
        "conditional overwrite must preserve TP on line 13; got {os_sys_lines:?}"
    );

    // 1d. New Python OWASP rules: LDAP, XPath, Insecure Cookie (TP + TN)
    let owasp_py = dir.path().join("owasp.py");
    let owasp_src = r#"
def bad_ldap(conn, username):
    return conn.search_s("dc=corp,dc=local", 2, f"(uid={username})")

def bad_xpath(tree, uid):
    return tree.xpath(f"//user[@id='{uid}']")

def bad_cookie(resp, token):
    resp.set_cookie("session", token, httponly=False)

def safe_cookie(resp, token):
    resp.set_cookie("session", token, httponly=True, secure=True, samesite="Strict")
"#;
    std::fs::write(&owasp_py, owasp_src).unwrap();
    let owasp_out = scanners::scan_file_with_relative_path(&owasp_py, "owasp.py", 512, false, true);
    let owasp_ids: Vec<&str> = owasp_out
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(
        owasp_ids.contains(&"py-ldap-injection"),
        "missing py-ldap-injection TP: {owasp_ids:?}"
    );
    assert!(
        owasp_ids.contains(&"py-xpath-injection"),
        "missing py-xpath-injection TP: {owasp_ids:?}"
    );
    assert!(
        owasp_ids.contains(&"py-insecure-cookie"),
        "missing py-insecure-cookie TP: {owasp_ids:?}"
    );
    assert_eq!(
        owasp_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "py-insecure-cookie")
            .count(),
        1,
        "safe_cookie must not trigger py-insecure-cookie"
    );
}

#[test]
fn reachability_comment_stripping_and_polyglot_ecosystems() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Write real project files across JS, Rust, Java (Maven), C# (NuGet), Elixir (Hex), Dart (Pub)
    std::fs::write(
        dir.path().join("app.js"),
        "// import 'ghost-npm'\nconst real = require('express');\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "// use ghost_crate::Foo;\nconst S: &str = \"ghost_crate::Bar\";\nuse serde::Serialize;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("Main.java"),
        "// import org.apache.commons.text.StringSubstitutor;\nimport org.apache.logging.log4j.LogManager;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("Program.cs"),
        "/* using Ghost.Pkg; */\nusing Newtonsoft.Json;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("app.ex"),
        "# alias Phoenix.LiveView\nimport Plug.Conn\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("main.dart"),
        "// import 'package:ghost_dart/ghost.dart';\nimport 'package:http/http.dart' as http;\n",
    )
    .unwrap();

    let index = UsageIndex::for_project(dir.path(), &[]);

    assert_eq!(index.lookup("npm", "express").referenced, Some(true));
    assert_eq!(index.lookup("npm", "ghost-npm").referenced, Some(false));

    assert_eq!(index.lookup("crates.io", "serde").referenced, Some(true));
    assert_eq!(index.lookup("crates.io", "ghost-crate").referenced, None);

    assert_eq!(
        index
            .lookup("Maven", "org.apache.logging.log4j:log4j-core")
            .referenced,
        Some(true)
    );
    assert_eq!(
        index
            .lookup("Maven", "org.apache.commons:commons-text")
            .referenced,
        None
    );

    assert_eq!(
        index.lookup("NuGet", "Newtonsoft.Json").referenced,
        Some(true)
    );
    assert_eq!(index.lookup("NuGet", "Ghost.Pkg").referenced, None);

    assert_eq!(index.lookup("Hex", "plug").referenced, Some(true));
    assert_eq!(index.lookup("Hex", "phoenix_live_view").referenced, None);

    assert_eq!(index.lookup("Pub", "http").referenced, Some(true));
    assert_eq!(index.lookup("Pub", "ghost_dart").referenced, Some(false));
}

// ===========================================================================
// 2. Android APK extraction & security findings benchmark
// ===========================================================================

fn build_utf16_axml_string_pool(strings: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(strings.len());
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        let units: Vec<u16> = s.encode_utf16().collect();
        data.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&0u16.to_le_bytes());
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let header_size: u16 = 28;
    let strings_start = u32::from(header_size) + (strings.len() as u32) * 4;
    let chunk_size = strings_start + data.len() as u32;
    let mut out = Vec::with_capacity(chunk_size as usize);
    out.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    out.extend_from_slice(&0u32.to_le_bytes()); // flags (UTF-16)
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

fn build_synthetic_axml_manifest() -> Vec<u8> {
    let strings = [
        "manifest",
        "package",
        "com.example.vulnerable",
        "versionName",
        "3.2.1",
        "application",
        "debuggable",
        "allowBackup",
        "usesCleartextTraffic",
        "activity",
        "name",
        ".ExportedAdminActivity",
        "exported",
    ];
    let pool = build_utf16_axml_string_pool(&strings);

    let start_elem = |name_idx: u32, attrs: &[(u32, u32, u8, u32)]| -> Vec<u8> {
        let mut c = Vec::new();
        let size = 36 + (attrs.len() as u32) * 20;
        c.extend_from_slice(&0x0102u16.to_le_bytes()); // RES_XML_START_ELEMENT_TYPE
        c.extend_from_slice(&16u16.to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&1u32.to_le_bytes()); // line
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        c.extend_from_slice(&name_idx.to_le_bytes());
        c.extend_from_slice(&20u16.to_le_bytes()); // attrStart
        c.extend_from_slice(&20u16.to_le_bytes()); // attrSize
        c.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        c.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        c.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
        for &(attr_name, raw_val, val_type, val_data) in attrs {
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            c.extend_from_slice(&attr_name.to_le_bytes());
            c.extend_from_slice(&raw_val.to_le_bytes());
            c.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
            c.push(0); // res0
            c.push(val_type);
            c.extend_from_slice(&val_data.to_le_bytes());
        }
        c
    };

    let end_elem = |name_idx: u32| -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&0x0103u16.to_le_bytes()); // RES_XML_END_ELEMENT_TYPE
        c.extend_from_slice(&16u16.to_le_bytes());
        c.extend_from_slice(&24u32.to_le_bytes());
        c.extend_from_slice(&1u32.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        c.extend_from_slice(&name_idx.to_le_bytes());
        c
    };

    let manifest_el = start_elem(0, &[(1, 2, 0x03, 2), (3, 4, 0x03, 4)]);
    let app_el = start_elem(
        5,
        &[
            (6, u32::MAX, 0x12, 1), // debuggable=true
            (7, u32::MAX, 0x12, 1), // allowBackup=true
            (8, u32::MAX, 0x12, 1), // usesCleartextTraffic=true
        ],
    );
    let act_el = start_elem(
        9,
        &[
            (10, 11, 0x03, 11),
            (12, u32::MAX, 0x12, 1), // exported=true, no permission
        ],
    );
    let act_end = end_elem(9);

    let total = 8 + pool.len() + manifest_el.len() + app_el.len() + act_el.len() + act_end.len();
    let mut xml = Vec::with_capacity(total);
    xml.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
    xml.extend_from_slice(&8u16.to_le_bytes());
    xml.extend_from_slice(&(total as u32).to_le_bytes());
    xml.extend_from_slice(&pool);
    xml.extend_from_slice(&manifest_el);
    xml.extend_from_slice(&app_el);
    xml.extend_from_slice(&act_el);
    xml.extend_from_slice(&act_end);
    xml
}

fn build_synthetic_dex(strings: &[&str], class_string_indices: &[u32]) -> Vec<u8> {
    let header_size: u32 = 112;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + (strings.len() as u32) * 4;
    let class_defs_off = type_ids_off + (class_string_indices.len() as u32) * 4;
    let string_data_start = class_defs_off + (class_string_indices.len() as u32) * 32;
    let mut string_offsets = Vec::with_capacity(strings.len());
    let mut string_data = Vec::new();
    for s in strings {
        string_offsets.push(string_data_start + string_data.len() as u32);
        let bytes = s.as_bytes();
        // ULEB128 length (strings are short < 127 bytes)
        string_data.push(bytes.len() as u8);
        string_data.extend_from_slice(bytes);
        string_data.push(0);
    }
    let file_size = string_data_start + string_data.len() as u32;
    let mut dex = vec![0u8; header_size as usize];
    dex[0..8].copy_from_slice(b"dex\n039\0");
    dex[32..36].copy_from_slice(&file_size.to_le_bytes());
    dex[36..40].copy_from_slice(&header_size.to_le_bytes());
    dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    dex[60..64].copy_from_slice(&string_ids_off.to_le_bytes());
    dex[64..68].copy_from_slice(&(class_string_indices.len() as u32).to_le_bytes());
    dex[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
    dex[96..100].copy_from_slice(&(class_string_indices.len() as u32).to_le_bytes());
    dex[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
    for off in string_offsets {
        dex.extend_from_slice(&off.to_le_bytes());
    }
    for &str_idx in class_string_indices {
        dex.extend_from_slice(&str_idx.to_le_bytes());
    }
    for type_idx in 0..class_string_indices.len() as u32 {
        let mut def = [0u8; 32];
        def[0..4].copy_from_slice(&type_idx.to_le_bytes());
        dex.extend_from_slice(&def);
    }
    dex.extend_from_slice(&string_data);
    dex
}

fn build_synthetic_resources_arsc(strings: &[&str]) -> Vec<u8> {
    let pool = build_utf16_axml_string_pool(strings);
    let total = 12 + pool.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // packageCount
    out.extend_from_slice(&pool);
    out
}

#[test]
fn android_apk_deep_extraction_and_canonical_issues() {
    let dir = tempfile::tempdir().expect("tempdir");
    let apk_path = dir.path().join("sample-app.apk");
    let file = std::fs::File::create(&apk_path).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

    zip.start_file("AndroidManifest.xml", opts).unwrap();
    zip.write_all(&build_synthetic_axml_manifest()).unwrap();

    zip.start_file("classes.dex", opts).unwrap();
    zip.write_all(&build_synthetic_dex(
        &[
            "Lokhttp3/OkHttpClient;",
            "okhttp/4.12.0",
            "addJavascriptInterface",
            "setJavaScriptEnabled",
            "setAllowUniversalAccessFromFileURLs",
            "Ljavax/net/ssl/X509TrustManager;",
            "ALLOW_ALL_HOSTNAME_VERIFIER",
        ],
        &[0],
    ))
    .unwrap();

    zip.start_file("META-INF/androidx.core_core.version", opts)
        .unwrap();
    zip.write_all(b"1.13.1\n").unwrap();

    zip.start_file("resources.arsc", opts).unwrap();
    zip.write_all(&build_synthetic_resources_arsc(&[
        "http://api.corp.example/v1/login",
        "http://schemas.android.com/apk/res/android",
        "network_security_config",
    ]))
    .unwrap();
    zip.finish().unwrap();

    let scan = native_binscan::scan(
        &apk_path,
        Arc::new(AtomicBool::new(false)),
        Arc::new(|_| {}),
    )
    .expect("APK scan should succeed");

    // Components extracted from AXML + DEX + META-INF
    let comp_names: Vec<(&str, &str)> = scan
        .result
        .components
        .iter()
        .map(|c| (c.product.as_str(), c.version.as_str()))
        .collect();
    assert!(
        comp_names
            .iter()
            .any(|(p, v)| p.contains("okhttp") && *v == "4.12.0"),
        "expected okhttp 4.12.0 from DEX, got {comp_names:?}"
    );
    assert!(
        comp_names
            .iter()
            .any(|(p, v)| p.contains("androidx.core") && *v == "1.13.1"),
        "expected androidx.core 1.13.1 from META-INF, got {comp_names:?}"
    );

    // Structured canonical APK security findings
    let issue_codes: Vec<&str> = scan
        .result
        .apk_issues
        .iter()
        .map(|i| i.code.as_str())
        .collect();
    for expected in [
        "apk-debuggable",
        "apk-allow-backup",
        "apk-cleartext-traffic",
        "apk-exported-unprotected-components",
        "apk-webview-js-interface",
        "apk-webview-file-access",
        "apk-tls-hostname-verification-disabled",
        "apk-resources-cleartext-endpoint",
        "apk-missing-v2-v3-signature",
    ] {
        assert!(
            issue_codes.contains(&expected),
            "missing expected APK finding `{expected}`; got {issue_codes:?}"
        );
    }
    // Well-known XML schema URL must NOT be flagged as cleartext app endpoint
    assert!(
        !scan
            .result
            .apk_issues
            .iter()
            .any(|i| i.detail.contains("schemas.android.com")),
        "schemas.android.com must be filtered from cleartext resource URLs"
    );
}

// ===========================================================================
// 3. Binary metadata, RPM NDB & OCI whiteout benchmark
// ===========================================================================

fn build_rpm_header_blob(name: &str, version: &str, release: &str, arch: &str) -> Vec<u8> {
    let mut store = Vec::new();
    let mut entries: Vec<(u32, u32, u32, u32)> = Vec::new();
    for (tag, val) in [
        (1000u32, name),
        (1001, version),
        (1002, release),
        (1022, arch),
    ] {
        let offset = store.len() as u32;
        store.extend_from_slice(val.as_bytes());
        store.push(0);
        entries.push((tag, 6, offset, 1)); // RPM_STRING_TYPE = 6
    }
    let mut blob = Vec::new();
    blob.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    blob.extend_from_slice(&(store.len() as u32).to_be_bytes());
    for (tag, ty, off, cnt) in entries {
        blob.extend_from_slice(&tag.to_be_bytes());
        blob.extend_from_slice(&ty.to_be_bytes());
        blob.extend_from_slice(&off.to_be_bytes());
        blob.extend_from_slice(&cnt.to_be_bytes());
    }
    blob.extend_from_slice(&store);
    blob
}

fn build_synthetic_rpm_ndb(rpm_blobs: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(b"RpmP");
    buf[4..8].copy_from_slice(&0u32.to_le_bytes()); // ndbversion
    buf[8..12].copy_from_slice(&1u32.to_le_bytes()); // generation
    buf[12..16].copy_from_slice(&1u32.to_le_bytes()); // slotnpages = 1

    for (idx, blob) in rpm_blobs.iter().enumerate() {
        let pkgidx = (idx + 1) as u32;
        let blkoff = (buf.len() / 16) as u32;
        let total_blob = 16 + blob.len();
        let padded = total_blob.div_ceil(16) * 16;
        let blkcnt = (padded / 16) as u32;

        let slot_off = (idx + 2) * 16;
        buf[slot_off..slot_off + 4].copy_from_slice(b"Slot");
        buf[slot_off + 4..slot_off + 8].copy_from_slice(&pkgidx.to_le_bytes());
        buf[slot_off + 8..slot_off + 12].copy_from_slice(&blkoff.to_le_bytes());
        buf[slot_off + 12..slot_off + 16].copy_from_slice(&blkcnt.to_le_bytes());

        let blob_start = buf.len();
        buf.extend_from_slice(b"Blob");
        buf.extend_from_slice(&pkgidx.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        buf.extend_from_slice(blob);
        buf.resize(blob_start + padded, 0);
    }
    buf
}

#[test]
fn binary_metadata_rpm_ndb_and_azure_linux_manifest() {
    // 3a. RPM NDB end-to-end scan through native_binscan::scan
    let dir = tempfile::tempdir().expect("tempdir");
    let ndb_dir = dir.path().join("usr/lib/sysimage/rpm");
    std::fs::create_dir_all(&ndb_dir).unwrap();
    let ndb_bytes = build_synthetic_rpm_ndb(&[
        build_rpm_header_blob("openssl-3", "3.1.4", "150600.2.1", "x86_64"),
        build_rpm_header_blob("curl", "8.6.0", "150600.1.3", "x86_64"),
    ]);
    std::fs::write(ndb_dir.join("Packages.db"), &ndb_bytes).unwrap();

    let scan = native_binscan::scan(
        dir.path(),
        Arc::new(AtomicBool::new(false)),
        Arc::new(|_| {}),
    )
    .expect("NDB scan should succeed");
    assert!(
        scan.result
            .components
            .iter()
            .any(|c| c.product == "openssl-3" && c.version.starts_with("3.1.4")),
        "expected openssl-3 from RPM NDB, got {:?}",
        scan.result.components
    );
    assert!(
        scan.result
            .components
            .iter()
            .any(|c| c.product == "curl" && c.version.starts_with("8.6.0")),
        "expected curl from RPM NDB, got {:?}",
        scan.result.components
    );

    // 3b. Azure Linux container-manifest-2 parsing. Columns: NAME,
    // VERSION-RELEASE, INSTALLTIME, BUILDTIME, VENDOR, EPOCH, SIZE, ARCH,
    // EPOCHNUM, SOURCERPM.
    let manifest =
        "openssl\t3.0.13-1.azl3\t1700000000\t1699990000\tMicrosoft Corporation\t(none)\t4000000\tx86_64\t0\topenssl-3.0.13-1.azl3.src.rpm\n\
                    glibc\t2.38-4.azl3\t1700000000\t1699990000\tMicrosoft Corporation\t(none)\t9000000\tx86_64\t0\tglibc-2.38-4.azl3.src.rpm\n";
    let azl_pkgs = oxaudit_parsers::os_packages::parse_rpm_container_manifest(manifest.as_bytes())
        .expect("Azure Linux manifest should parse")
        .packages;
    assert_eq!(azl_pkgs.len(), 2);
    assert_eq!(azl_pkgs[0].name, "openssl");
    assert_eq!(azl_pkgs[0].version, "3.0.13-1.azl3");
    // The source package is the last column's, not the vendor's.
    assert_eq!(azl_pkgs[0].source_name.as_deref(), Some("openssl"));
    assert_eq!(azl_pkgs[1].source_name.as_deref(), Some("glibc"));

    // 3c. PE VS_VERSION_INFO UTF-16LE extraction
    let mut pe = vec![0u8; 64];
    pe[0..2].copy_from_slice(b"MZ");
    for s in [
        "VS_VERSION_INFO",
        "StringFileInfo",
        "ProductName",
        "OpenSSL Toolkit",
        "FileVersion",
        "3.2.1.0",
    ] {
        for u in s.encode_utf16() {
            pe.extend_from_slice(&u.to_le_bytes());
        }
        pe.extend_from_slice(&[0, 0, 0, 0]);
    }
    let pe_info = oxaudit_parsers::binary_meta::extract_pe_version_info(&pe)
        .expect("PE VS_VERSION_INFO should extract");
    assert_eq!(pe_info.product_name.as_deref(), Some("OpenSSL Toolkit"));
    assert_eq!(pe_info.file_version.as_deref(), Some("3.2.1.0"));
}

// ===========================================================================
// 4. Advisory matching, versioning & PURL accuracy benchmark
// ===========================================================================

#[test]
fn advisory_matching_versioning_and_pep503_accuracy() {
    // 4a. Single-version [introduced == last_affected] OSV range
    let advisory = json!({
        "id": "GHSA-test-single-ver",
        "affected": [{
            "package": { "ecosystem": "PyPI", "name": "My_Sample.Pkg" },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    { "introduced": "1.2.3" },
                    { "last_affected": "1.2.3" }
                ]
            }]
        }]
    });
    let mut notes = MatchNotes::default();
    assert_eq!(
        record_affects(&advisory, "PyPI", "my--sample__pkg", "1.2.3", &mut notes),
        Verdict::Affected,
        "exact single-version boundary + PEP 503 collapse must match"
    );
    assert_eq!(
        record_affects(&advisory, "PyPI", "my-sample-pkg", "1.2.2", &mut notes),
        Verdict::NotAffected
    );
    assert_eq!(
        record_affects(&advisory, "PyPI", "my-sample-pkg", "1.2.4", &mut notes),
        Verdict::NotAffected
    );

    // 4b. Debian non-numeric epoch refused cleanly; large numeric components ordered accurately
    assert_eq!(
        versioning::compare(VersionFamily::Debian, "abc:1.0", "1.0"),
        None,
        "non-numeric Debian epoch must be refused rather than silently treated as 0"
    );
    assert_eq!(
        versioning::compare(
            VersionFamily::Debian,
            "1.0+git20250101123456789012345",
            "1.0+git20250101123456789012346"
        ),
        Some(std::cmp::Ordering::Less),
        "arbitrary-precision Debian numeric segments must compare numerically"
    );
}

// ===========================================================================
// 5. Dynamic template (Nuclei) & YARA accuracy benchmark
// ===========================================================================

#[cfg(feature = "templates")]
#[test]
fn nuclei_json_extractor_internal_gate_and_truncation_guard() {
    use oxaudit_nuclei::{
        HttpResponseData, HttpRun, HttpTarget, LoadLimits, Support, Template, XorShiftContext,
    };

    let make_resp = |status: u16, reason: &str, url: &str, body: &[u8]| HttpResponseData {
        status,
        reason: reason.into(),
        version: "HTTP/1.1".into(),
        url: Some(url.to_string()),
        headers: Vec::new(),
        body: body.to_vec(),
        duration_ms: 1,
        tls: None,
    };

    // 5a. JSON extractor + internal matcher gating across chained HTTP blocks
    let yaml = r#"
id: accuracy-json-chain
info:
  name: JSON chain accuracy check
  author: oxaudit
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/meta"
    matchers:
      - type: status
        status: [200]
        internal: true
    extractors:
      - type: json
        name: build_token
        internal: true
        json:
          - ".meta.token"
  - method: GET
    path:
      - "{{BaseURL}}/api/secret?t={{build_token}}"
    matchers:
      - type: word
        words: ["EXPOSED"]
"#;
    let tpl = Template::load(yaml, "accuracy-json-chain.yaml", LoadLimits::default())
        .expect("template should load");
    assert_eq!(tpl.support(), Support::Supported);

    // Negative case: first request returns 404 -> internal matcher fails -> second block must NOT run
    let mut gated_run = HttpRun::new(
        &tpl,
        HttpTarget::parse("https://app.example.co.uk").unwrap(),
        Box::new(XorShiftContext::new(1, 0)),
    );
    let _req1 = gated_run.next_request().unwrap().unwrap();
    gated_run.on_response(make_resp(
        404,
        "Not Found",
        "https://app.example.co.uk/api/meta",
        br#"{"meta":{"token":"tok99"}}"#,
    ));
    assert!(
        gated_run.next_request().is_none(),
        "failed internal matcher must gate subsequent HTTP blocks"
    );

    // Positive case: first request returns 200 -> json extractor feeds second block -> match!
    let mut ok_run = HttpRun::new(
        &tpl,
        HttpTarget::parse("https://app.example.co.uk").unwrap(),
        Box::new(XorShiftContext::new(1, 0)),
    );
    let _req1 = ok_run.next_request().unwrap().unwrap();
    ok_run.on_response(make_resp(
        200,
        "OK",
        "https://app.example.co.uk/api/meta",
        br#"{"meta":{"token":"tok99"}}"#,
    ));
    let req2 = ok_run
        .next_request()
        .expect("second block should run")
        .expect("second request should plan");
    assert!(
        req2.url.contains("t=tok99"),
        "JSON extractor value must flow into chained request URL: {}",
        req2.url
    );
    let out = ok_run.on_response(make_resp(200, "OK", &req2.url, b"EXPOSED"));
    assert!(out.matched, "chained request should match");

    // 5b. Truncated-body negative matcher guard (TN when body was truncated)
    let neg_yaml = r#"
id: accuracy-neg-trunc
info:
  name: Negative body check
  author: oxaudit
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/page"
    matchers:
      - type: word
        part: body
        negative: true
        words: ["SECURITY_FOOTER"]
"#;
    let neg_tpl =
        Template::load(neg_yaml, "accuracy-neg-trunc.yaml", LoadLimits::default()).unwrap();
    assert_eq!(neg_tpl.support(), Support::Supported);
    let mut trunc_run = HttpRun::new(
        &neg_tpl,
        HttpTarget::parse("https://app.example.co.uk").unwrap(),
        Box::new(XorShiftContext::new(2, 0)),
    );
    let _ = trunc_run.next_request().unwrap().unwrap();
    let trunc_out = trunc_run.on_response_truncated(
        make_resp(
            200,
            "OK",
            "https://app.example.co.uk/page",
            b"partial prefix without footer",
        ),
        true,
    );
    assert!(
        !trunc_out.matched,
        "negative body matcher must not false-positive on truncated HTTP response"
    );
}

#[cfg(feature = "yara")]
#[test]
fn yara_per_rule_fallback_preserves_valid_rules_and_line_numbers() {
    use oxaudit_yara::{CompileLimits, RuleSet, RuleSource};
    use std::time::Duration;

    let mixed_source = RuleSource {
        namespace: "accuracy".into(),
        origin: "mixed.yar".into(),
        text: r#"
rule good_rule_before {
    strings:
        $a = "OXAUDIT_MARKER_ALPHA"
    condition:
        $a
}

rule broken_rule_middle {
    strings:
        $b = "BROKEN"
    condition:
        definitely_not_a_valid_identifier_here
}

rule good_rule_after {
    strings:
        $c = "OXAUDIT_MARKER_BETA"
    condition:
        $c
}
"#
        .into(),
    };

    let compiled = RuleSet::compile(&[mixed_source], &CompileLimits::default())
        .expect("mixed YARA file must compile surviving rules via per-rule fallback");
    assert_eq!(compiled.rules().len(), 2, "both valid rules must survive");
    assert_eq!(
        compiled.skipped().len(),
        1,
        "only the broken rule should be skipped"
    );
    assert!(
        compiled.skipped()[0].line.is_some_and(|line| line >= 9),
        "skipped rule error should report accurate file line offset, got {:?}",
        compiled.skipped()[0]
    );

    let mut scanner = compiled.scanner();
    let hits = scanner
        .scan(
            b"payload OXAUDIT_MARKER_ALPHA and OXAUDIT_MARKER_BETA",
            Duration::from_secs(5),
        )
        .expect("scan should succeed");
    let matched_ids: Vec<&str> = hits.iter().map(|m| m.rule.as_str()).collect();
    assert!(matched_ids.contains(&"good_rule_before"));
    assert!(matched_ids.contains(&"good_rule_after"));
}
