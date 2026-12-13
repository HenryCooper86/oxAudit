//! Native Android APK parsers: binary Android XML (`AndroidManifest.xml`),
//! Dalvik Executable (`classes*.dex`), Gradle `META-INF/*.version` files,
//! `app-metadata.properties`, and `META-INF/*.RSA`/`.DSA`/`.EC` signing blocks.
//!
//! Pure byte-to-data parsing with strict bounds checks and no I/O so hostile
//! or malformed APKs never panic or allocate unbounded memory.

use std::collections::BTreeSet;

/// Upper bound on string pool / DEX table entries to prevent OOM on hostile inputs.
const MAX_STRING_POOL_ENTRIES: usize = 65_536;
const MAX_AXML_CHUNKS: usize = 16_384;
const MAX_DEX_STRINGS: usize = 200_000;
const MAX_DEX_CLASSES: usize = 100_000;
const MAX_SINGLE_STRING_BYTES: usize = 4_096;

/// One exported Android component (`activity`, `service`, `receiver`, `provider`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedComponent {
    pub kind: String,
    pub name: String,
    pub permission: Option<String>,
    pub implicit_intent_filter: bool,
    pub is_launcher: bool,
}

/// Actionable static security finding extracted from an Android APK (manifest,
/// signing block, DEX bytecode, or `resources.arsc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkManifestIssue {
    pub code: &'static str,
    pub severity: &'static str,
    pub cwe: &'static str,
    pub title: &'static str,
    pub detail: String,
}

/// Summary of `resources.arsc` global string pool security signals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApkResourcesInfo {
    pub has_network_security_config: bool,
    pub cleartext_urls: Vec<String>,
    pub issues: Vec<ApkManifestIssue>,
}

/// Summary of the APK Signing Block (v2/v3/v3.1) sitting before the ZIP EOCD.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApkSigningBlockInfo {
    pub has_v2: bool,
    pub has_v3: bool,
}

/// Parsed summary of a binary Android `AndroidManifest.xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AndroidManifestInfo {
    pub package_name: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub debuggable: bool,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub has_network_security_config: bool,
    pub permissions: Vec<String>,
    pub exported_components: Vec<ExportedComponent>,
    pub issues: Vec<ApkManifestIssue>,
}

/// A Maven/AndroidX component coordinate extracted from an APK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkLibrary {
    pub coordinates: String,
    pub version: Option<String>,
    pub source_note: &'static str,
}

/// Parsed summary of a Dalvik Executable (`classes*.dex`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DexInfo {
    pub dex_version: String,
    pub class_count: usize,
    pub string_count: usize,
    pub libraries: Vec<ApkLibrary>,
    pub issues: Vec<ApkManifestIssue>,
}

/// Findings from an APK signing block (`META-INF/*.RSA`, `.DSA`, `.EC`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApkSignatureInfo {
    pub debug_certificate: bool,
    pub weak_digest_algorithm: Option<&'static str>,
}

// ---------------------------------------------------------------------------
// Helpers for little-endian reads & ULEB128
// ---------------------------------------------------------------------------

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_uleb128(bytes: &[u8], off: &mut usize) -> Option<u32> {
    let mut result: u32 = 0;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *bytes.get(*off)?;
        *off += 1;
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

// ---------------------------------------------------------------------------
// Path predicates & META-INF/*.version / app-metadata.properties
// ---------------------------------------------------------------------------

/// Last member path segment after any `!` archive separators.
fn member_tail(path: &str) -> &str {
    let inner = path.rsplit('!').next().unwrap_or(path);
    inner.trim_start_matches('/')
}

/// True when `path` refers to an APK root `AndroidManifest.xml`.
pub fn is_android_manifest_path(path: &str) -> bool {
    member_tail(path).eq_ignore_ascii_case("AndroidManifest.xml")
}

/// True when `path` refers to an APK root `resources.arsc`.
pub fn is_resources_arsc_path(path: &str) -> bool {
    member_tail(path).eq_ignore_ascii_case("resources.arsc")
}

/// True when `path` refers to a `META-INF/*.RSA`, `.DSA`, or `.EC` signature file.
pub fn is_apk_signature_path(path: &str) -> bool {
    let tail = member_tail(path);
    let Some(file) = tail.strip_prefix("META-INF/") else {
        return false;
    };
    if file.contains('/') {
        return false;
    }
    let upper = file.to_ascii_uppercase();
    upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC")
}

/// Parse Gradle/AndroidX `META-INF/<group>_<artifact>.version` files (e.g.
/// `META-INF/androidx.core_core.version` containing `1.12.0`).
pub fn parse_meta_inf_version(path: &str, bytes: &[u8]) -> Option<(String, String)> {
    let tail = member_tail(path);
    let file = tail.strip_prefix("META-INF/")?;
    if file.contains('/') || !file.ends_with(".version") || bytes.len() > 256 {
        return None;
    }
    let stem = file.strip_suffix(".version")?;
    let version = std::str::from_utf8(bytes).ok()?.trim();
    if version.is_empty()
        || version.len() > 64
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return None;
    }
    // Gradle writes `<group>_<artifact>.version` for AndroidX / Google / Square / etc.
    // Some JetBrains kotlinx artifacts omit the group (e.g. `kotlinx-coroutines-core.version`).
    let coordinates = if let Some((group, artifact)) = stem.split_once('_') {
        if group.is_empty() || artifact.is_empty() || !group.contains('.') {
            return None;
        }
        format!("{group}:{artifact}")
    } else if stem.starts_with("kotlinx-") {
        format!("org.jetbrains.kotlinx:{stem}")
    } else if stem.starts_with("kotlin-") {
        format!("org.jetbrains.kotlin:{stem}")
    } else {
        return None;
    };
    Some((coordinates, version.to_string()))
}

/// Parse `META-INF/com/android/build/gradle/app-metadata.properties` for the
/// Android Gradle Plugin (`agpVersion`) coordinate.
pub fn parse_app_metadata_properties(path: &str, bytes: &[u8]) -> Option<(String, String)> {
    let tail = member_tail(path);
    if !tail.eq_ignore_ascii_case("META-INF/com/android/build/gradle/app-metadata.properties")
        || bytes.len() > 8 * 1024
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            if key.trim() == "agpVersion" {
                let version = val.trim();
                if !version.is_empty() && version.len() <= 64 {
                    return Some((
                        "com.android.tools.build:gradle".to_string(),
                        version.to_string(),
                    ));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Binary Android XML (AXML) parser
// ---------------------------------------------------------------------------

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const FLAG_UTF8: u32 = 1 << 8;

const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

fn parse_string_pool(chunk: &[u8]) -> Option<Vec<String>> {
    if chunk.len() < 28 {
        return None;
    }
    let string_count = read_u32_le(chunk, 8)? as usize;
    if string_count > MAX_STRING_POOL_ENTRIES {
        return None;
    }
    let flags = read_u32_le(chunk, 16)?;
    let strings_start = read_u32_le(chunk, 20)? as usize;
    if strings_start > chunk.len() {
        return None;
    }
    let is_utf8 = (flags & FLAG_UTF8) != 0;
    let offsets_end = 28usize.checked_add(string_count.checked_mul(4)?)?;
    if offsets_end > chunk.len() {
        return None;
    }

    let mut out = Vec::with_capacity(string_count.min(1024));
    for i in 0..string_count {
        let rel = read_u32_le(chunk, 28 + i * 4)? as usize;
        let Some(pos) = strings_start.checked_add(rel) else {
            out.push(String::new());
            continue;
        };
        if pos >= chunk.len() {
            out.push(String::new());
            continue;
        }
        let s = if is_utf8 {
            decode_axml_utf8(chunk, pos).unwrap_or_default()
        } else {
            decode_axml_utf16(chunk, pos).unwrap_or_default()
        };
        out.push(s);
    }
    Some(out)
}

fn read_axml_utf8_len(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    if (first & 0x80) != 0 {
        let second = *bytes.get(*pos)?;
        *pos += 1;
        Some((((first & 0x7f) as usize) << 8) | (second as usize))
    } else {
        Some(first as usize)
    }
}

fn decode_axml_utf8(bytes: &[u8], mut pos: usize) -> Option<String> {
    let _utf16_len = read_axml_utf8_len(bytes, &mut pos)?;
    let byte_len = read_axml_utf8_len(bytes, &mut pos)?;
    let bounded = byte_len.min(MAX_SINGLE_STRING_BYTES);
    let end = pos.checked_add(bounded)?;
    let slice = bytes.get(pos..end)?;
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn decode_axml_utf16(bytes: &[u8], mut pos: usize) -> Option<String> {
    let first = read_u16_le(bytes, pos)?;
    pos += 2;
    let char_len = if (first & 0x8000) != 0 {
        let second = read_u16_le(bytes, pos)?;
        pos += 2;
        (((first & 0x7fff) as usize) << 16) | (second as usize)
    } else {
        first as usize
    };
    let bounded = char_len.min(MAX_SINGLE_STRING_BYTES / 2);
    let byte_len = bounded.checked_mul(2)?;
    let slice = bytes.get(pos..pos.checked_add(byte_len)?)?;
    let units: Vec<u16> = slice
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

#[derive(Debug, Default)]
struct ActiveComponent {
    kind: String,
    name: String,
    exported_attr: Option<bool>,
    permission: Option<String>,
    has_intent_filter: bool,
    is_launcher: bool,
}

/// Parse a binary Android `AndroidManifest.xml` (AXML) buffer.
/// Returns `None` if `bytes` is not a valid binary AXML document.
pub fn parse_android_manifest(bytes: &[u8]) -> Option<AndroidManifestInfo> {
    if bytes.len() < 8 {
        return None;
    }
    let root_type = read_u16_le(bytes, 0)?;
    let root_header = read_u16_le(bytes, 2)? as usize;
    let root_size = read_u32_le(bytes, 4)? as usize;
    if root_type != RES_XML_TYPE || root_header < 8 || root_header > bytes.len() {
        return None;
    }
    let limit = root_size.min(bytes.len());
    let mut offset = root_header;
    let mut strings: Vec<String> = Vec::new();
    let mut info = AndroidManifestInfo::default();
    let mut perms = BTreeSet::new();
    let mut current_component: Option<ActiveComponent> = None;
    let mut in_intent_filter = false;
    let mut has_main_action = false;
    let mut has_launcher_category = false;

    for _ in 0..MAX_AXML_CHUNKS {
        if offset + 8 > limit {
            break;
        }
        let chunk_type = read_u16_le(bytes, offset)?;
        let header_size = read_u16_le(bytes, offset + 2)? as usize;
        let chunk_size = read_u32_le(bytes, offset + 4)? as usize;
        if chunk_size < 8 || header_size < 8 || offset + chunk_size > limit {
            break;
        }
        let chunk = &bytes[offset..offset + chunk_size];

        match chunk_type {
            RES_STRING_POOL_TYPE if strings.is_empty() => {
                if let Some(pool) = parse_string_pool(chunk) {
                    strings = pool;
                }
            }
            RES_XML_START_ELEMENT_TYPE if chunk.len() >= header_size + 20 => {
                let ext = &chunk[header_size..];
                let name_idx = read_u32_le(ext, 4)? as usize;
                let attr_start = read_u16_le(ext, 8)? as usize;
                let attr_size = read_u16_le(ext, 10)? as usize;
                let attr_count = read_u16_le(ext, 12)? as usize;
                let tag = strings.get(name_idx).map(String::as_str).unwrap_or("");

                type AxmlAttr<'a> = (&'a str, Option<String>, Option<i32>, Option<bool>);
                let mut attrs: Vec<AxmlAttr<'_>> = Vec::with_capacity(attr_count.min(64));
                if attr_size >= 20 {
                    for i in 0..attr_count.min(128) {
                        let Some(aoff) = attr_start.checked_add(i.checked_mul(attr_size)?) else {
                            break;
                        };
                        if aoff + 20 > ext.len() {
                            break;
                        }
                        let aname_idx = read_u32_le(ext, aoff + 4)? as usize;
                        let raw_val_idx = read_u32_le(ext, aoff + 8)?;
                        let val_type = ext[aoff + 15];
                        let val_data = read_u32_le(ext, aoff + 16)?;
                        let aname = strings.get(aname_idx).map(String::as_str).unwrap_or("");
                        let str_val = if val_type == TYPE_STRING {
                            strings.get(val_data as usize).cloned()
                        } else if raw_val_idx != u32::MAX {
                            strings.get(raw_val_idx as usize).cloned()
                        } else {
                            None
                        };
                        let int_val = match val_type {
                            TYPE_INT_DEC | TYPE_INT_HEX => Some(val_data as i32),
                            _ => None,
                        };
                        let bool_val = match val_type {
                            TYPE_INT_BOOLEAN => Some(val_data != 0),
                            TYPE_INT_DEC | TYPE_INT_HEX => Some(val_data != 0),
                            TYPE_STRING => str_val.as_deref().and_then(|s| {
                                match s.to_ascii_lowercase().as_str() {
                                    "true" => Some(true),
                                    "false" => Some(false),
                                    _ => None,
                                }
                            }),
                            _ => None,
                        };
                        attrs.push((aname, str_val, int_val, bool_val));
                    }
                }

                match tag {
                    "manifest" => {
                        for (k, sv, iv, _) in &attrs {
                            match *k {
                                "package" => info.package_name = sv.clone(),
                                "versionName" => info.version_name = sv.clone(),
                                "versionCode" => {
                                    info.version_code = iv
                                        .map(i64::from)
                                        .or_else(|| sv.as_deref().and_then(|s| s.parse().ok()));
                                }
                                _ => {}
                            }
                        }
                    }
                    "uses-sdk" => {
                        for (k, sv, iv, _) in &attrs {
                            let parsed = iv
                                .and_then(|v| u32::try_from(v).ok())
                                .or_else(|| sv.as_deref().and_then(|s| s.parse().ok()));
                            match *k {
                                "minSdkVersion" => info.min_sdk = parsed,
                                "targetSdkVersion" => info.target_sdk = parsed,
                                _ => {}
                            }
                        }
                    }
                    "uses-permission" | "uses-permission-sdk-23" => {
                        for (k, sv, _, _) in &attrs {
                            if *k == "name" {
                                if let Some(p) = sv.as_ref().filter(|s| !s.is_empty()) {
                                    perms.insert(p.clone());
                                }
                            }
                        }
                    }
                    "application" => {
                        for (k, sv, _, bv) in &attrs {
                            match *k {
                                "debuggable" => {
                                    if *bv == Some(true) {
                                        info.debuggable = true;
                                    }
                                }
                                "allowBackup" => info.allow_backup = *bv,
                                "usesCleartextTraffic" => info.uses_cleartext_traffic = *bv,
                                "networkSecurityConfig" if sv.is_some() || bv.is_some() => {
                                    info.has_network_security_config = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                        let mut comp = ActiveComponent {
                            kind: tag.to_string(),
                            ..Default::default()
                        };
                        for (k, sv, _, bv) in &attrs {
                            match *k {
                                "name" => {
                                    if let Some(n) = sv {
                                        comp.name = n.clone();
                                    }
                                }
                                "exported" => comp.exported_attr = *bv,
                                "permission" | "readPermission" | "writePermission" => {
                                    if let Some(p) = sv.as_ref().filter(|s| !s.is_empty()) {
                                        comp.permission = Some(p.clone());
                                    }
                                }
                                _ => {}
                            }
                        }
                        current_component = Some(comp);
                    }
                    "intent-filter" => {
                        in_intent_filter = true;
                        has_main_action = false;
                        has_launcher_category = false;
                        if let Some(comp) = current_component.as_mut() {
                            comp.has_intent_filter = true;
                        }
                    }
                    "action" if in_intent_filter => {
                        for (k, sv, _, _) in &attrs {
                            if *k == "name" && sv.as_deref() == Some("android.intent.action.MAIN") {
                                has_main_action = true;
                            }
                        }
                    }
                    "category" if in_intent_filter => {
                        for (k, sv, _, _) in &attrs {
                            if *k == "name"
                                && sv.as_deref() == Some("android.intent.category.LAUNCHER")
                            {
                                has_launcher_category = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            RES_XML_END_ELEMENT_TYPE if chunk.len() >= header_size + 8 => {
                let ext = &chunk[header_size..];
                let name_idx = read_u32_le(ext, 4)? as usize;
                let tag = strings.get(name_idx).map(String::as_str).unwrap_or("");
                match tag {
                    "intent-filter" => {
                        if has_main_action && has_launcher_category {
                            if let Some(comp) = current_component.as_mut() {
                                comp.is_launcher = true;
                            }
                        }
                        in_intent_filter = false;
                    }
                    "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                        if let Some(comp) = current_component.take() {
                            // Exported if explicitly `exported="true"`, or (when
                            // `exported` is omitted) if it declares an intent-filter.
                            let is_exported = match comp.exported_attr {
                                Some(explicit) => explicit,
                                None => comp.has_intent_filter,
                            };
                            if is_exported {
                                info.exported_components.push(ExportedComponent {
                                    kind: comp.kind,
                                    name: comp.name,
                                    permission: comp.permission,
                                    implicit_intent_filter: comp.exported_attr.is_none()
                                        && comp.has_intent_filter,
                                    is_launcher: comp.is_launcher,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }

        offset += chunk_size;
    }

    info.permissions = perms.into_iter().collect();

    // Synthesize deterministic manifest security issues.
    if info.debuggable {
        info.issues.push(ApkManifestIssue {
            code: "apk-debuggable",
            severity: "high",
            cwe: "CWE-489",
            title: "Android application is debuggable",
            detail: "AndroidManifest.xml sets android:debuggable=\"true\", allowing runtime debugging and memory inspection on release devices".into(),
        });
    }
    if info.uses_cleartext_traffic == Some(true) {
        info.issues.push(ApkManifestIssue {
            code: "apk-cleartext-traffic",
            severity: "medium",
            cwe: "CWE-319",
            title: "Android application permits cleartext HTTP traffic",
            detail: "AndroidManifest.xml sets android:usesCleartextTraffic=\"true\", permitting unencrypted HTTP traffic".into(),
        });
    }
    if info.allow_backup == Some(true) {
        info.issues.push(ApkManifestIssue {
            code: "apk-allow-backup",
            severity: "low",
            cwe: "CWE-921",
            title: "Android application allows ADB backup",
            detail: "AndroidManifest.xml sets android:allowBackup=\"true\", permitting ADB backup extraction of app data".into(),
        });
    }
    if let Some(min_sdk) = info.min_sdk {
        if min_sdk > 0 && min_sdk < 23 {
            info.issues.push(ApkManifestIssue {
                code: "apk-low-min-sdk",
                severity: "low",
                cwe: "CWE-1104",
                title: "Android application targets legacy minSdkVersion (< 23)",
                detail: format!(
                    "AndroidManifest.xml declares minSdkVersion={min_sdk} (< 23), exposing users to legacy runtime permission and WebView/TLS weaknesses"
                ),
            });
        }
    }
    let unprotected: Vec<&str> = info
        .exported_components
        .iter()
        .filter(|c| !c.is_launcher && c.permission.is_none())
        .map(|c| c.name.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    if !unprotected.is_empty() {
        let preview = if unprotected.len() > 5 {
            format!(
                "{} (+{} more)",
                unprotected[..5].join(", "),
                unprotected.len() - 5
            )
        } else {
            unprotected.join(", ")
        };
        info.issues.push(ApkManifestIssue {
            code: "apk-exported-unprotected-components",
            severity: "medium",
            cwe: "CWE-926",
            title: "Android manifest exports unprotected components",
            detail: format!(
                "AndroidManifest.xml exports {} non-launcher component(s) without an android:permission guard: {preview}",
                unprotected.len()
            ),
        });
    }

    Some(info)
}

// ---------------------------------------------------------------------------
// Dalvik Executable (DEX) parser
// ---------------------------------------------------------------------------

/// Well-known Android/JVM library class prefixes and optional string-table
/// version prefixes that reliably name bundled SDKs inside `classes*.dex`.
struct DexLibraryRule {
    class_prefix: &'static str,
    coordinates: &'static str,
    /// Optional literal prefix in the DEX string pool whose remainder is the
    /// exact version (e.g. `"okhttp/"` -> `"4.12.0"`).
    version_prefix: Option<&'static str>,
}

const DEX_LIBRARY_RULES: &[DexLibraryRule] = &[
    DexLibraryRule {
        class_prefix: "Lokhttp3/",
        coordinates: "com.squareup.okhttp3:okhttp",
        version_prefix: Some("okhttp/"),
    },
    DexLibraryRule {
        class_prefix: "Lcom/squareup/okhttp/",
        coordinates: "com.squareup.okhttp:okhttp",
        version_prefix: Some("okhttp/"),
    },
    DexLibraryRule {
        class_prefix: "Lretrofit2/",
        coordinates: "com.squareup.retrofit2:retrofit",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lcom/google/gson/",
        coordinates: "com.google.code.gson:gson",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lorg/bouncycastle/",
        coordinates: "org.bouncycastle:bcprov-jdk15on",
        version_prefix: Some("BouncyCastle Security Provider v"),
    },
    DexLibraryRule {
        class_prefix: "Lcom/fasterxml/jackson/core/",
        coordinates: "com.fasterxml.jackson.core:jackson-core",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lcom/fasterxml/jackson/databind/",
        coordinates: "com.fasterxml.jackson.core:jackson-databind",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lio/netty/",
        coordinates: "io.netty:netty-all",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lorg/apache/cordova/",
        coordinates: "org.apache.cordova:framework",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lio/flutter/embedding/",
        coordinates: "io.flutter:flutter_embedding",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lcom/facebook/react/",
        coordinates: "com.facebook.react:react-android",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lnet/sqlcipher/",
        coordinates: "net.zetetic:android-database-sqlcipher",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lorg/conscrypt/",
        coordinates: "org.conscrypt:conscrypt-android",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lorg/jsoup/",
        coordinates: "org.jsoup:jsoup",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lcom/google/protobuf/",
        coordinates: "com.google.protobuf:protobuf-javalite",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lorg/apache/commons/text/",
        coordinates: "org.apache.commons:commons-text",
        version_prefix: None,
    },
    DexLibraryRule {
        class_prefix: "Lorg/apache/logging/log4j/",
        coordinates: "org.apache.logging.log4j:log4j-core",
        version_prefix: None,
    },
];

fn extract_clean_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .unwrap_or(trimmed.len());
    let cand = &trimmed[..end];
    if cand.len() >= 3
        && cand.len() <= 32
        && cand.contains('.')
        && cand.as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        Some(cand.to_string())
    } else {
        None
    }
}

/// True when `bytes` begins with a valid Dalvik Executable magic (`dex\n0XX\0`).
pub fn is_dex_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && &bytes[0..4] == b"dex\n"
        && bytes[4] == b'0'
        && bytes[5].is_ascii_digit()
        && bytes[6].is_ascii_digit()
        && bytes[7] == 0
}

fn read_dex_string(bytes: &[u8], string_ids_off: usize, idx: usize) -> Option<String> {
    let data_off = read_u32_le(bytes, string_ids_off.checked_add(idx.checked_mul(4)?)?)? as usize;
    if data_off >= bytes.len() {
        return None;
    }
    let mut cursor = data_off;
    let _utf16_len = read_uleb128(bytes, &mut cursor)?;
    let start = cursor;
    let max_end = (start + MAX_SINGLE_STRING_BYTES).min(bytes.len());
    let end = bytes[start..max_end]
        .iter()
        .position(|&b| b == 0)
        .map(|rel| start + rel)
        .unwrap_or(max_end);
    Some(String::from_utf8_lossy(&bytes[start..end]).into_owned())
}

/// Parse a Dalvik Executable (`classes*.dex`) header, class descriptors, and
/// string pool to identify bundled JVM/Android libraries and versions.
pub fn parse_dex(bytes: &[u8]) -> Option<DexInfo> {
    if bytes.len() < 112 || !is_dex_magic(bytes) {
        return None;
    }
    let dex_version = String::from_utf8_lossy(&bytes[4..7]).into_owned();
    let string_ids_size = read_u32_le(bytes, 56)? as usize;
    let string_ids_off = read_u32_le(bytes, 60)? as usize;
    let type_ids_size = read_u32_le(bytes, 64)? as usize;
    let type_ids_off = read_u32_le(bytes, 68)? as usize;
    let class_defs_size = read_u32_le(bytes, 96)? as usize;
    let class_defs_off = read_u32_le(bytes, 100)? as usize;

    let bounded_strings = string_ids_size.min(MAX_DEX_STRINGS);
    let bounded_classes = class_defs_size.min(MAX_DEX_CLASSES);

    let mut matched_rules = vec![false; DEX_LIBRARY_RULES.len()];
    let mut rule_versions: Vec<Option<String>> = vec![None; DEX_LIBRARY_RULES.len()];

    // 1. Inspect class definitions -> type_ids -> string_ids for library prefixes.
    for i in 0..bounded_classes {
        let Some(def_off) = class_defs_off.checked_add(i.checked_mul(32)?) else {
            break;
        };
        let Some(type_idx) = read_u32_le(bytes, def_off).map(|v| v as usize) else {
            break;
        };
        if type_idx >= type_ids_size {
            continue;
        }
        let Some(desc_idx) = type_ids_off
            .checked_add(type_idx.checked_mul(4)?)
            .and_then(|off| read_u32_le(bytes, off))
            .map(|v| v as usize)
        else {
            continue;
        };
        if desc_idx >= string_ids_size {
            continue;
        }
        let Some(desc) = read_dex_string(bytes, string_ids_off, desc_idx) else {
            continue;
        };
        for (idx, rule) in DEX_LIBRARY_RULES.iter().enumerate() {
            if !matched_rules[idx] && desc.starts_with(rule.class_prefix) {
                matched_rules[idx] = true;
            }
        }
    }

    // 2. Scan the DEX string pool for library versions AND high-signal Android
    //    security patterns (WebView JS bridge / file access, trust-all TLS,
    //    embedded AWS/private-key material).
    let mut has_add_js_interface = false;
    let mut has_set_js_enabled = false;
    let mut has_webview_file_access = false;
    let mut has_trust_manager = false;
    let mut has_allow_all_hostname = false;
    let mut has_hardcoded_secret = false;

    for i in 0..bounded_strings {
        let Some(s) = read_dex_string(bytes, string_ids_off, i) else {
            continue;
        };
        for (idx, rule) in DEX_LIBRARY_RULES.iter().enumerate() {
            if matched_rules[idx] && rule_versions[idx].is_none() {
                if let Some(prefix) = rule.version_prefix {
                    if let Some(rest) = s.strip_prefix(prefix) {
                        if let Some(ver) = extract_clean_version(rest) {
                            rule_versions[idx] = Some(ver);
                        }
                    }
                }
            }
        }
        match s.as_str() {
            "addJavascriptInterface" => has_add_js_interface = true,
            "setJavaScriptEnabled" => has_set_js_enabled = true,
            "setAllowUniversalAccessFromFileURLs" | "setAllowFileAccessFromFileURLs" => {
                has_webview_file_access = true;
            }
            "Ljavax/net/ssl/X509TrustManager;" | "checkServerTrusted" => {
                has_trust_manager = true;
            }
            "AllowAllHostnameVerifier" | "ALLOW_ALL_HOSTNAME_VERIFIER" => {
                has_allow_all_hostname = true;
            }
            _ => {
                if !has_hardcoded_secret
                    && (s.contains("-----BEGIN RSA PRIVATE KEY-----")
                        || s.contains("-----BEGIN PRIVATE KEY-----")
                        || s.contains("-----BEGIN EC PRIVATE KEY-----")
                        || (s.starts_with("AKIA")
                            && s.len() == 20
                            && s.bytes().all(|b| b.is_ascii_alphanumeric())))
                {
                    has_hardcoded_secret = true;
                }
            }
        }
    }

    let mut issues = Vec::new();
    if has_add_js_interface && has_set_js_enabled {
        issues.push(ApkManifestIssue {
            code: "apk-webview-js-interface",
            severity: "medium",
            cwe: "CWE-749",
            title: "Android WebView exposes JavaScript bridge",
            detail: "DEX bytecode references both setJavaScriptEnabled and addJavascriptInterface; ensure only trusted origins load and @JavascriptInterface methods are strictly bounded".into(),
        });
    }
    if has_webview_file_access {
        issues.push(ApkManifestIssue {
            code: "apk-webview-file-access",
            severity: "high",
            cwe: "CWE-200",
            title: "Android WebView enables file URL access",
            detail: "DEX bytecode references setAllowUniversalAccessFromFileURLs / setAllowFileAccessFromFileURLs, allowing scripts in file:// contexts to read arbitrary local files".into(),
        });
    }
    if has_trust_manager && has_allow_all_hostname {
        issues.push(ApkManifestIssue {
            code: "apk-tls-hostname-verification-disabled",
            severity: "high",
            cwe: "CWE-295",
            title: "Android app disables TLS hostname verification",
            detail: "DEX bytecode references AllowAllHostnameVerifier alongside X509TrustManager, exposing HTTPS connections to man-in-the-middle interception".into(),
        });
    }
    if has_hardcoded_secret {
        issues.push(ApkManifestIssue {
            code: "apk-dex-hardcoded-secret",
            severity: "high",
            cwe: "CWE-798",
            title: "Hardcoded credential or private key embedded in DEX bytecode",
            detail: "DEX string table contains a hardcoded AWS access key or PEM private key block"
                .into(),
        });
    }

    let mut libraries = Vec::new();
    for (idx, rule) in DEX_LIBRARY_RULES.iter().enumerate() {
        if matched_rules[idx] {
            libraries.push(ApkLibrary {
                coordinates: rule.coordinates.to_string(),
                version: rule_versions[idx].clone(),
                source_note: "dex-class-table",
            });
        }
    }

    Some(DexInfo {
        dex_version,
        class_count: class_defs_size,
        string_count: string_ids_size,
        libraries,
        issues,
    })
}

// ---------------------------------------------------------------------------
// `resources.arsc` (`RES_TABLE_TYPE`) parser & APK Signing Block v2/v3 detector
// ---------------------------------------------------------------------------

const RES_TABLE_TYPE: u16 = 0x0002;

/// Parse the global string pool inside `resources.arsc` (`RES_TABLE_TYPE`) to
/// surface network security config references and hardcoded cleartext endpoints.
pub fn parse_resources_arsc(bytes: &[u8]) -> Option<ApkResourcesInfo> {
    if bytes.len() < 12 {
        return None;
    }
    let root_type = read_u16_le(bytes, 0)?;
    let root_header = read_u16_le(bytes, 2)? as usize;
    let root_size = read_u32_le(bytes, 4)? as usize;
    if root_type != RES_TABLE_TYPE || root_header < 12 || root_header > bytes.len() {
        return None;
    }
    let limit = root_size.min(bytes.len());
    if root_header + 8 > limit {
        return None;
    }
    let pool_type = read_u16_le(bytes, root_header)?;
    let pool_size = read_u32_le(bytes, root_header + 4)? as usize;
    if pool_type != RES_STRING_POOL_TYPE || root_header + pool_size > limit {
        return None;
    }
    let pool = parse_string_pool(&bytes[root_header..root_header + pool_size])?;
    let mut info = ApkResourcesInfo::default();
    let mut seen_urls = BTreeSet::new();
    for s in &pool {
        if s.contains("network_security_config") {
            info.has_network_security_config = true;
        }
        if let Some(rest) = s.strip_prefix("http://") {
            let host = rest.split(['/', ':', '?']).next().unwrap_or("");
            let benign = host.is_empty()
                || host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "10.0.2.2"
                || host.ends_with(".android.com")
                || host == "schemas.android.com"
                || host == "www.w3.org"
                || host == "xmlpull.org"
                || host == "ns.adobe.com"
                || host == "example.com";
            if !benign && host.contains('.') && seen_urls.len() < 10 && seen_urls.insert(s.clone())
            {
                info.cleartext_urls.push(s.clone());
            }
        }
    }
    if !info.cleartext_urls.is_empty() {
        info.issues.push(ApkManifestIssue {
            code: "apk-resources-cleartext-endpoint",
            severity: "low",
            cwe: "CWE-319",
            title: "Cleartext HTTP endpoint embedded in Android resources",
            detail: format!(
                "resources.arsc embeds {} non-local cleartext HTTP URL(s): {}",
                info.cleartext_urls.len(),
                info.cleartext_urls.join(", ")
            ),
        });
    }
    Some(info)
}

/// Detect the APK Signing Block (`APK Sig Block 42`) placed immediately before
/// the ZIP central directory and identify v2 (`0x7109871a`) / v3 (`0xf05368c0` /
/// `0x1b93ad61`) signature schemes.
pub fn inspect_apk_signing_block(bytes: &[u8]) -> Option<ApkSigningBlockInfo> {
    const MAGIC: &[u8; 16] = b"APK Sig Block 42";
    const ID_V2: u32 = 0x7109_871a;
    const ID_V3: u32 = 0xf053_68c0;
    const ID_V31: u32 = 0x1b93_ad61;

    // Locate magic near the end of the APK (usually just before central dir).
    let magic_pos = bytes
        .windows(MAGIC.len())
        .rposition(|w| w == MAGIC.as_slice())?;
    if magic_pos < 8 {
        return None;
    }
    let size_of_block =
        u64::from_le_bytes(bytes[magic_pos - 8..magic_pos].try_into().ok()?) as usize;
    let block_end = magic_pos + MAGIC.len();
    let block_start = block_end.checked_sub(size_of_block)?.checked_sub(8)?;
    let pair_end = magic_pos - 8;
    let mut cursor = block_start + 8;
    let mut info = ApkSigningBlockInfo::default();
    let mut pairs = 0usize;
    while cursor + 12 <= pair_end && pairs < 64 {
        let len = u64::from_le_bytes(bytes[cursor..cursor + 8].try_into().ok()?) as usize;
        cursor += 8;
        if len < 4 || cursor.checked_add(len).is_none_or(|e| e > pair_end) {
            break;
        }
        let id = read_u32_le(bytes, cursor)?;
        match id {
            ID_V2 => info.has_v2 = true,
            ID_V3 | ID_V31 => info.has_v3 = true,
            _ => {}
        }
        cursor += len;
        pairs += 1;
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// APK Signature block (`META-INF/*.RSA` / `.DSA` / `.EC`) inspector
// ---------------------------------------------------------------------------

/// Inspect a DER-encoded PKCS#7 APK signature file (`META-INF/*.RSA`/`.DSA`/`.EC`)
/// for debug signing certificates and weak legacy digest algorithms (MD5 / SHA-1).
pub fn inspect_apk_signature(bytes: &[u8]) -> Option<ApkSignatureInfo> {
    // PKCS#7 SignedData starts with ASN.1 SEQUENCE tag 0x30.
    if bytes.len() < 32 || bytes[0] != 0x30 {
        return None;
    }
    let debug_certificate = contains_subslice(bytes, b"Android Debug")
        && (contains_subslice(bytes, b"androiddebugkey")
            || contains_subslice(bytes, b"Android")
            || contains_subslice(bytes, b"US"));

    // Standard DER OID encodings for weak signature/digest algorithms:
    // md5WithRSAEncryption:  1.2.840.113549.1.1.4 -> 06 09 2a 86 48 86 f7 0d 01 01 04
    // sha1WithRSAEncryption: 1.2.840.113549.1.1.5 -> 06 09 2a 86 48 86 f7 0d 01 01 05
    // dsa-with-sha1:         1.2.840.10040.4.3    -> 06 07 2a 86 48 ce 38 04 03
    // ecdsa-with-SHA1:       1.2.840.10045.4.1    -> 06 07 2a 86 48 ce 3d 04 01
    const OID_MD5_RSA: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04,
    ];
    const OID_SHA1_RSA: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05,
    ];
    const OID_SHA1_DSA: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03];
    const OID_SHA1_ECDSA: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];

    let weak_digest_algorithm = if contains_subslice(bytes, OID_MD5_RSA) {
        Some("MD5withRSA")
    } else if contains_subslice(bytes, OID_SHA1_RSA) {
        Some("SHA1withRSA")
    } else if contains_subslice(bytes, OID_SHA1_DSA) {
        Some("SHA1withDSA")
    } else if contains_subslice(bytes, OID_SHA1_ECDSA) {
        Some("SHA1withECDSA")
    } else {
        None
    };

    Some(ApkSignatureInfo {
        debug_certificate,
        weak_digest_algorithm,
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_utf8_string_pool(strings: &[&str]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(data.len() as u32);
            data.push(s.encode_utf16().count() as u8);
            data.push(s.len() as u8);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let strings_start = 28 + offsets.len() * 4;
        let total = strings_start + data.len();
        let mut chunk = Vec::with_capacity(total);
        chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        chunk.extend_from_slice(&28u16.to_le_bytes());
        chunk.extend_from_slice(&(total as u32).to_le_bytes());
        chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        chunk.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        chunk.extend_from_slice(&(strings_start as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        for off in offsets {
            chunk.extend_from_slice(&off.to_le_bytes());
        }
        chunk.extend_from_slice(&data);
        chunk
    }

    fn build_start_elem(name_idx: u32, attrs: &[(u32, u8, u32)]) -> Vec<u8> {
        let header_size = 16u16;
        let ext_size = 20 + attrs.len() * 20;
        let total = header_size as usize + ext_size;
        let mut chunk = Vec::with_capacity(total);
        chunk.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        chunk.extend_from_slice(&header_size.to_le_bytes());
        chunk.extend_from_slice(&(total as u32).to_le_bytes());
        chunk.extend_from_slice(&1u32.to_le_bytes()); // line
        chunk.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
                                                          // ext
        chunk.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        chunk.extend_from_slice(&name_idx.to_le_bytes());
        chunk.extend_from_slice(&20u16.to_le_bytes()); // attrStart
        chunk.extend_from_slice(&20u16.to_le_bytes()); // attrSize
        chunk.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        chunk.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        chunk.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        chunk.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
        for &(a_name, v_type, v_data) in attrs {
            chunk.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            chunk.extend_from_slice(&a_name.to_le_bytes());
            let raw = if v_type == TYPE_STRING {
                v_data
            } else {
                u32::MAX
            };
            chunk.extend_from_slice(&raw.to_le_bytes());
            chunk.extend_from_slice(&8u16.to_le_bytes()); // typed value size
            chunk.push(0); // res0
            chunk.push(v_type);
            chunk.extend_from_slice(&v_data.to_le_bytes());
        }
        chunk
    }

    fn build_end_elem(name_idx: u32) -> Vec<u8> {
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
        chunk.extend_from_slice(&16u16.to_le_bytes());
        chunk.extend_from_slice(&24u32.to_le_bytes());
        chunk.extend_from_slice(&1u32.to_le_bytes());
        chunk.extend_from_slice(&u32::MAX.to_le_bytes());
        chunk.extend_from_slice(&u32::MAX.to_le_bytes());
        chunk.extend_from_slice(&name_idx.to_le_bytes());
        chunk
    }

    #[test]
    fn parses_binary_axml_manifest_and_detects_security_issues() {
        let pool = [
            "manifest",                     // 0
            "package",                      // 1
            "com.example.shop",             // 2
            "versionName",                  // 3
            "2.4.1",                        // 4
            "versionCode",                  // 5
            "uses-sdk",                     // 6
            "minSdkVersion",                // 7
            "targetSdkVersion",             // 8
            "uses-permission",              // 9
            "name",                         // 10
            "android.permission.INTERNET",  // 11
            "application",                  // 12
            "debuggable",                   // 13
            "usesCleartextTraffic",         // 14
            "allowBackup",                  // 15
            "service",                      // 16
            "com.example.shop.SyncService", // 17
            "exported",                     // 18
        ];
        let mut body = Vec::new();
        body.extend_from_slice(&build_utf8_string_pool(&pool));
        body.extend_from_slice(&build_start_elem(
            0,
            &[
                (1, TYPE_STRING, 2),
                (3, TYPE_STRING, 4),
                (5, TYPE_INT_DEC, 241),
            ],
        ));
        body.extend_from_slice(&build_start_elem(
            6,
            &[(7, TYPE_INT_DEC, 21), (8, TYPE_INT_DEC, 34)],
        ));
        body.extend_from_slice(&build_end_elem(6));
        body.extend_from_slice(&build_start_elem(9, &[(10, TYPE_STRING, 11)]));
        body.extend_from_slice(&build_end_elem(9));
        body.extend_from_slice(&build_start_elem(
            12,
            &[
                (13, TYPE_INT_BOOLEAN, 1),
                (14, TYPE_INT_BOOLEAN, 1),
                (15, TYPE_INT_BOOLEAN, 1),
            ],
        ));
        body.extend_from_slice(&build_start_elem(
            16,
            &[(10, TYPE_STRING, 17), (18, TYPE_INT_BOOLEAN, 1)],
        ));
        body.extend_from_slice(&build_end_elem(16));
        body.extend_from_slice(&build_end_elem(12));
        body.extend_from_slice(&build_end_elem(0));

        let total = 8 + body.len();
        let mut axml = Vec::with_capacity(total);
        axml.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&(total as u32).to_le_bytes());
        axml.extend_from_slice(&body);

        let parsed = parse_android_manifest(&axml).expect("valid axml");
        assert_eq!(parsed.package_name.as_deref(), Some("com.example.shop"));
        assert_eq!(parsed.version_name.as_deref(), Some("2.4.1"));
        assert_eq!(parsed.version_code, Some(241));
        assert_eq!(parsed.min_sdk, Some(21));
        assert_eq!(parsed.target_sdk, Some(34));
        assert!(parsed.debuggable);
        assert_eq!(parsed.uses_cleartext_traffic, Some(true));
        assert_eq!(parsed.allow_backup, Some(true));
        assert_eq!(parsed.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(parsed.exported_components.len(), 1);
        let codes: Vec<&str> = parsed.issues.iter().map(|i| i.code).collect();
        assert!(codes.contains(&"apk-debuggable"));
        assert!(codes.contains(&"apk-cleartext-traffic"));
        assert!(codes.contains(&"apk-allow-backup"));
        assert!(codes.contains(&"apk-low-min-sdk"));
        assert!(codes.contains(&"apk-exported-unprotected-components"));
    }

    #[test]
    fn parses_meta_inf_version_and_app_metadata() {
        assert_eq!(
            parse_meta_inf_version("app.apk!/META-INF/androidx.core_core.version", b"1.12.0\n"),
            Some(("androidx.core:core".into(), "1.12.0".into()))
        );
        assert_eq!(
            parse_meta_inf_version(
                "app.apk!/META-INF/kotlinx-coroutines-core.version",
                b"1.8.1"
            ),
            Some((
                "org.jetbrains.kotlinx:kotlinx-coroutines-core".into(),
                "1.8.1".into()
            ))
        );
        assert_eq!(
            parse_app_metadata_properties(
                "app.apk!/META-INF/com/android/build/gradle/app-metadata.properties",
                b"appMetadataVersion=1.1\nagpVersion=8.5.2\n"
            ),
            Some(("com.android.tools.build:gradle".into(), "8.5.2".into()))
        );
    }

    #[test]
    fn parses_dex_class_table_and_okhttp_version() {
        // Minimal valid DEX with 2 strings, 1 type, 1 class_def.
        let strings = ["Lokhttp3/OkHttpClient;", "okhttp/4.12.0"];
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n039\0");

        let string_ids_off = dex.len();
        dex.resize(string_ids_off + strings.len() * 4, 0);
        let type_ids_off = dex.len();
        dex.extend_from_slice(&0u32.to_le_bytes()); // type 0 -> string 0
        let class_defs_off = dex.len();
        let mut class_def = [0u8; 32];
        class_def[0..4].copy_from_slice(&0u32.to_le_bytes()); // class_idx = type 0
        dex.extend_from_slice(&class_def);

        for (i, s) in strings.iter().enumerate() {
            let off = dex.len() as u32;
            dex[string_ids_off + i * 4..string_ids_off + (i + 1) * 4]
                .copy_from_slice(&off.to_le_bytes());
            dex.push(s.len() as u8); // uleb128 utf16 len
            dex.extend_from_slice(s.as_bytes());
            dex.push(0);
        }

        let file_size = dex.len() as u32;
        dex[32..36].copy_from_slice(&file_size.to_le_bytes());
        dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
        dex[64..68].copy_from_slice(&1u32.to_le_bytes());
        dex[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        dex[96..100].copy_from_slice(&1u32.to_le_bytes());
        dex[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());

        let parsed = parse_dex(&dex).expect("valid dex");
        assert_eq!(parsed.dex_version, "039");
        assert_eq!(parsed.class_count, 1);
        assert_eq!(parsed.libraries.len(), 1);
        assert_eq!(
            parsed.libraries[0].coordinates,
            "com.squareup.okhttp3:okhttp"
        );
        assert_eq!(parsed.libraries[0].version.as_deref(), Some("4.12.0"));
    }

    #[test]
    fn inspects_apk_debug_cert_and_weak_sha1_oid() {
        let mut sig = vec![0x30u8; 40];
        sig.extend_from_slice(b"CN=Android Debug,O=Android,C=US");
        sig.extend_from_slice(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05,
        ]);
        let info = inspect_apk_signature(&sig).expect("pkcs7");
        assert!(info.debug_certificate);
        assert_eq!(info.weak_digest_algorithm, Some("SHA1withRSA"));
    }
}
