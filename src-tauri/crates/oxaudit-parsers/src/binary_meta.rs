//! Binary structural metadata extractors:
//! - Rust `cargo-auditable` embedded `.dep-v0` / `__dep_v0` section locator & JSON parser
//! - Windows PE `VS_VERSION_INFO` StringFileInfo metadata extractor
//! - Mach-O `LC_ID_DYLIB` install name & version extractor (32/64-bit & universal fat)
//!
//! Pure byte-slice parsing with strict bounds checks and no I/O.

use serde_json::Value;

const MAX_AUDITABLE_CRATES: usize = 10_000;
const MAX_MACHO_FAT_ARCHES: usize = 16;
const MAX_MACHO_LOAD_COMMANDS: usize = 1_024;
const MAX_SECTIONS: usize = 1_024;

/// A crate dependency embedded by `cargo auditable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoAuditableCrate {
    pub name: String,
    pub version: String,
    pub source: String,
}

/// What a `cargo-auditable` payload yielded. An entry of the `packages`
/// array with no usable name or version is left out of `crates` and counted
/// in `unreadable`, so the list never looks complete while a crate went
/// unread.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CargoAuditableInventory {
    pub crates: Vec<CargoAuditableCrate>,
    /// Entries with no usable name or version.
    pub unreadable: usize,
}

/// Metadata extracted from a Windows PE `VS_VERSION_INFO` resource block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeVersionInfo {
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub file_version: Option<String>,
    pub company_name: Option<String>,
    pub original_filename: Option<String>,
    pub file_description: Option<String>,
}

/// Dylib identity extracted from a Mach-O `LC_ID_DYLIB` load command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachODylibInfo {
    pub install_name: String,
    pub library_name: String,
    pub current_version: String,
}

// ---------------------------------------------------------------------------
// Integer helpers
// ---------------------------------------------------------------------------

// Every offset comes from the file, so the end of a field is a checked add:
// an offset near `usize::MAX` is refused rather than wrapped around.
fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64_le(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
fn u16_be(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}
fn u32_be(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64_be(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

// ---------------------------------------------------------------------------
// 1. Rust `cargo-auditable` section locator & JSON parser
// ---------------------------------------------------------------------------

/// Locate the raw (zlib-compressed) `cargo-auditable` `.dep-v0` / `__dep_v0`
/// section inside an ELF, PE, or Mach-O binary.
pub fn extract_dep_v0_section(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.starts_with(b"\x7fELF") {
        elf_section(bytes, b".dep-v0")
    } else if bytes.starts_with(b"MZ") {
        pe_section(bytes, b".dep-v0")
    } else {
        macho_section(bytes, b"__dep_v0").or_else(|| macho_section(bytes, b".dep-v0"))
    }
}

fn elf_section<'a>(bytes: &'a [u8], target_name: &[u8]) -> Option<&'a [u8]> {
    if bytes.len() < 64 {
        return None;
    }
    let class = bytes[4]; // 1 = 32-bit, 2 = 64-bit
    let data = bytes[5]; // 1 = LE, 2 = BE
    let le = match data {
        1 => true,
        2 => false,
        _ => return None,
    };
    let r16 = |o: usize| {
        if le {
            u16_le(bytes, o)
        } else {
            u16_be(bytes, o)
        }
    };
    let r32 = |o: usize| {
        if le {
            u32_le(bytes, o)
        } else {
            u32_be(bytes, o)
        }
    };
    let r64 = |o: usize| {
        if le {
            u64_le(bytes, o)
        } else {
            u64_be(bytes, o)
        }
    };

    let (shoff, shentsize, shnum, shstrndx) = match class {
        1 => (
            r32(32)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
            r16(50)? as usize,
        ),
        2 => (
            r64(40)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
            r16(62)? as usize,
        ),
        _ => return None,
    };
    if shnum == 0 || shnum > MAX_SECTIONS || shstrndx >= shnum || shentsize < 40 {
        return None;
    }
    let strtab_hdr = shoff.checked_add(shstrndx.checked_mul(shentsize)?)?;
    let (strtab_off, strtab_size) = match class {
        1 => (
            r32(strtab_hdr.checked_add(16)?)? as usize,
            r32(strtab_hdr.checked_add(20)?)? as usize,
        ),
        2 => (
            r64(strtab_hdr.checked_add(24)?)? as usize,
            r64(strtab_hdr.checked_add(32)?)? as usize,
        ),
        _ => return None,
    };
    let strtab = bytes.get(strtab_off..strtab_off.checked_add(strtab_size)?)?;

    for idx in 0..shnum {
        let hdr = shoff.checked_add(idx.checked_mul(shentsize)?)?;
        let name_off = r32(hdr)? as usize;
        if name_off >= strtab.len() {
            continue;
        }
        let end = strtab[name_off..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| name_off + rel)
            .unwrap_or(strtab.len());
        if &strtab[name_off..end] == target_name {
            let (off, size) = match class {
                1 => (
                    r32(hdr.checked_add(16)?)? as usize,
                    r32(hdr.checked_add(20)?)? as usize,
                ),
                2 => (
                    r64(hdr.checked_add(24)?)? as usize,
                    r64(hdr.checked_add(32)?)? as usize,
                ),
                _ => return None,
            };
            return bytes.get(off..off.checked_add(size)?);
        }
    }
    None
}

fn pe_section<'a>(bytes: &'a [u8], target_name: &[u8]) -> Option<&'a [u8]> {
    let pe_off = u32_le(bytes, 0x3c)? as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return None;
    }
    let coff = pe_off + 4;
    let num_sections = u16_le(bytes, coff + 2)? as usize;
    let opt_hdr_size = u16_le(bytes, coff + 16)? as usize;
    if num_sections == 0 || num_sections > MAX_SECTIONS {
        return None;
    }
    let sections_start = coff.checked_add(20)?.checked_add(opt_hdr_size)?;
    for idx in 0..num_sections {
        let sh = sections_start.checked_add(idx.checked_mul(40)?)?;
        let raw_name = bytes.get(sh..sh + 8)?;
        let name = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
        if name == target_name {
            let raw_size = u32_le(bytes, sh + 16)? as usize;
            let raw_ptr = u32_le(bytes, sh + 20)? as usize;
            let virt_size = u32_le(bytes, sh + 8)? as usize;
            let size = if virt_size > 0 && virt_size <= raw_size {
                virt_size
            } else {
                raw_size
            };
            return bytes.get(raw_ptr..raw_ptr.checked_add(size)?);
        }
    }
    None
}

fn macho_slices(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.len() < 8 {
        return Vec::new();
    }
    let magic = &bytes[0..4];
    // 32-bit universal fat (big-endian or little-endian)
    if magic == b"\xca\xfe\xba\xbe" || magic == b"\xbe\xba\xfe\xca" {
        let be = magic == b"\xca\xfe\xba\xbe";
        let nfat = if be {
            u32_be(bytes, 4).unwrap_or(0)
        } else {
            u32_le(bytes, 4).unwrap_or(0)
        } as usize;
        if nfat == 0 || nfat > MAX_MACHO_FAT_ARCHES {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in 0..nfat {
            let entry = 8 + i * 20;
            let (off, size) = if be {
                (u32_be(bytes, entry + 8), u32_be(bytes, entry + 12))
            } else {
                (u32_le(bytes, entry + 8), u32_le(bytes, entry + 12))
            };
            if let (Some(off), Some(size)) = (off, size) {
                if let Some(end) = (off as usize).checked_add(size as usize) {
                    if let Some(slice) = bytes.get(off as usize..end) {
                        out.push(slice);
                    }
                }
            }
        }
        return out;
    }
    // 64-bit universal fat (FAT_MAGIC_64 / FAT_CIGAM_64)
    if magic == b"\xca\xfe\xba\xbf" || magic == b"\xbf\xba\xfe\xca" {
        let be = magic == b"\xca\xfe\xba\xbf";
        let nfat = if be {
            u32_be(bytes, 4).unwrap_or(0)
        } else {
            u32_le(bytes, 4).unwrap_or(0)
        } as usize;
        if nfat == 0 || nfat > MAX_MACHO_FAT_ARCHES {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in 0..nfat {
            let entry = 8 + i * 32;
            let (off, size) = if be {
                (u64_be(bytes, entry + 8), u64_be(bytes, entry + 16))
            } else {
                (u64_le(bytes, entry + 8), u64_le(bytes, entry + 16))
            };
            if let (Some(off), Some(size)) = (off, size) {
                if let (Ok(off), Ok(size)) = (usize::try_from(off), usize::try_from(size)) {
                    if let Some(end) = off.checked_add(size) {
                        if let Some(slice) = bytes.get(off..end) {
                            out.push(slice);
                        }
                    }
                }
            }
        }
        return out;
    }
    vec![bytes]
}

fn macho_header_info(slice: &[u8]) -> Option<(bool, bool, usize, usize)> {
    if slice.len() < 28 {
        return None;
    }
    let (is_64, le) = match &slice[0..4] {
        b"\xce\xfa\xed\xfe" => (false, true),
        b"\xcf\xfa\xed\xfe" => (true, true),
        b"\xfe\xed\xfa\xce" => (false, false),
        b"\xfe\xed\xfa\xcf" => (true, false),
        _ => return None,
    };
    let hdr_size = if is_64 { 32 } else { 28 };
    if slice.len() < hdr_size {
        return None;
    }
    let ncmds = if le {
        u32_le(slice, 16)? as usize
    } else {
        u32_be(slice, 16)? as usize
    };
    Some((is_64, le, hdr_size, ncmds.min(MAX_MACHO_LOAD_COMMANDS)))
}

fn macho_section<'a>(bytes: &'a [u8], target_sect: &[u8]) -> Option<&'a [u8]> {
    for slice in macho_slices(bytes) {
        let Some((is_64, le, mut off, ncmds)) = macho_header_info(slice) else {
            continue;
        };
        let r32 = |o: usize| {
            if le {
                u32_le(slice, o)
            } else {
                u32_be(slice, o)
            }
        };
        let r64 = |o: usize| {
            if le {
                u64_le(slice, o)
            } else {
                u64_be(slice, o)
            }
        };
        for _ in 0..ncmds {
            let cmd = r32(off)?;
            let cmdsize = r32(off + 4)? as usize;
            if cmdsize < 8 || off.checked_add(cmdsize)? > slice.len() {
                break;
            }
            // LC_SEGMENT = 0x1, LC_SEGMENT_64 = 0x19
            if (!is_64 && cmd == 0x1 && cmdsize >= 56) || (is_64 && cmd == 0x19 && cmdsize >= 72) {
                let (nsects, mut soff, sect_stride) = if is_64 {
                    (r32(off + 64)? as usize, off + 72, 80usize)
                } else {
                    (r32(off + 48)? as usize, off + 56, 68usize)
                };
                for _ in 0..nsects.min(MAX_SECTIONS) {
                    if soff + sect_stride > off + cmdsize {
                        break;
                    }
                    let sect_raw = slice.get(soff..soff + 16)?;
                    let sect_name = sect_raw.split(|&b| b == 0).next().unwrap_or(sect_raw);
                    if sect_name == target_sect {
                        let (foff, fsize) = if is_64 {
                            (r32(soff + 48)? as usize, r64(soff + 40)? as usize)
                        } else {
                            (r32(soff + 40)? as usize, r32(soff + 36)? as usize)
                        };
                        return slice.get(foff..foff.checked_add(fsize)?);
                    }
                    soff += sect_stride;
                }
            }
            off += cmdsize;
        }
    }
    None
}

/// Parse the decompressed JSON payload of a `cargo-auditable` `.dep-v0` section.
/// A payload listing more than `MAX_AUDITABLE_CRATES` packages is an error,
/// never a list with its end cut off; an entry with no usable name or version
/// is counted as unreadable, never dropped.
pub fn parse_cargo_auditable_json(json_bytes: &[u8]) -> Result<CargoAuditableInventory, String> {
    let doc: Value = serde_json::from_slice(json_bytes)
        .map_err(|e| format!("cargo-auditable payload is not valid JSON: {e}"))?;
    let packages = doc
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo-auditable payload has no packages array".to_string())?;
    if packages.len() > MAX_AUDITABLE_CRATES {
        return Err(format!(
            "cargo-auditable payload lists more than {MAX_AUDITABLE_CRATES} packages: not read"
        ));
    }
    let mut out = Vec::with_capacity(packages.len());
    let mut unreadable = 0;
    for pkg in packages {
        let field = |key: &str| {
            pkg.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        if let (Some(name), Some(version)) = (field("name"), field("version")) {
            let source = pkg
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("crates.io")
                .to_string();
            out.push(CargoAuditableCrate {
                name: name.to_string(),
                version: version.to_string(),
                source,
            });
        } else {
            unreadable += 1;
        }
    }
    Ok(CargoAuditableInventory {
        crates: out,
        unreadable,
    })
}

// ---------------------------------------------------------------------------
// 2. Windows PE `VS_VERSION_INFO` extractor
// ---------------------------------------------------------------------------

fn encode_utf16le_with_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn read_utf16le_nul(bytes: &[u8], start: usize, max_chars: usize) -> Option<String> {
    let mut units = Vec::new();
    let mut pos = start;
    while units.len() < max_chars {
        let unit = u16_le(bytes, pos)?;
        if unit == 0 {
            break;
        }
        units.push(unit);
        pos += 2;
    }
    if units.is_empty() {
        return None;
    }
    let decoded = String::from_utf16_lossy(&units).trim().to_string();
    (!decoded.is_empty()).then_some(decoded)
}

fn find_utf16_kv(window: &[u8], key: &str) -> Option<String> {
    let needle = encode_utf16le_with_nul(key);
    let pos = window
        .windows(needle.len())
        .position(|w| w == needle.as_slice())?;
    // In Windows VS_VERSIONINFO String structs, the value follows the key
    // NUL terminator padded to a 4-byte boundary (2 or 4 bytes after key NUL).
    let mut val_start = pos + needle.len();
    // Skip at most 4 bytes of zero padding to reach the first non-zero UTF-16LE char.
    for _ in 0..2 {
        if u16_le(window, val_start) == Some(0) {
            val_start += 2;
        } else {
            break;
        }
    }
    let value = read_utf16le_nul(window, val_start, 128)?;
    // Reject obvious binary garbage (control chars).
    if value.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(value)
}

/// Extract Windows `VS_VERSION_INFO` StringFileInfo fields from a PE binary.
pub fn extract_pe_version_info(bytes: &[u8]) -> Option<PeVersionInfo> {
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let marker = encode_utf16le_with_nul("StringFileInfo");
    let start = bytes
        .windows(marker.len())
        .position(|w| w == marker.as_slice())?;
    let window = &bytes[start..(start + 16 * 1024).min(bytes.len())];
    let info = PeVersionInfo {
        product_name: find_utf16_kv(window, "ProductName"),
        product_version: find_utf16_kv(window, "ProductVersion"),
        file_version: find_utf16_kv(window, "FileVersion"),
        company_name: find_utf16_kv(window, "CompanyName"),
        original_filename: find_utf16_kv(window, "OriginalFilename"),
        file_description: find_utf16_kv(window, "FileDescription"),
    };
    if info.product_name.is_some()
        || info.original_filename.is_some()
        || info.product_version.is_some()
        || info.file_version.is_some()
    {
        Some(info)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// 3. Mach-O `LC_ID_DYLIB` extractor
// ---------------------------------------------------------------------------

/// Extract `LC_ID_DYLIB` install name and `current_version` from a Mach-O
/// shared library (or all slices of a universal fat binary).
pub fn extract_macho_dylib_info(bytes: &[u8]) -> Vec<MachODylibInfo> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for slice in macho_slices(bytes) {
        let Some((_is_64, le, mut off, ncmds)) = macho_header_info(slice) else {
            continue;
        };
        let r32 = |o: usize| {
            if le {
                u32_le(slice, o)
            } else {
                u32_be(slice, o)
            }
        };
        for _ in 0..ncmds {
            let Some(cmd) = r32(off) else { break };
            let Some(cmdsize) = r32(off + 4).map(|v| v as usize) else {
                break;
            };
            if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|e| e > slice.len()) {
                break;
            }
            // LC_ID_DYLIB = 0x0d (header is 24 bytes: cmd, cmdsize, name_off, timestamp, current_version, compat_version)
            if cmd == 0x0d && cmdsize >= 24 {
                if let (Some(name_off), Some(ver_raw)) = (r32(off + 8), r32(off + 16)) {
                    let name_start = off + name_off as usize;
                    let cmd_end = off + cmdsize;
                    if name_start < cmd_end {
                        let raw = &slice[name_start..cmd_end];
                        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        let install_name = String::from_utf8_lossy(&raw[..nul]).trim().to_string();
                        if !install_name.is_empty() && ver_raw != 0 {
                            let major = (ver_raw >> 16) & 0xffff;
                            let minor = (ver_raw >> 8) & 0xff;
                            let patch = ver_raw & 0xff;
                            let version = format!("{major}.{minor}.{patch}");
                            let base = install_name
                                .rsplit('/')
                                .next()
                                .unwrap_or(&install_name)
                                .split('.')
                                .next()
                                .unwrap_or(&install_name)
                                .to_string();
                            let key = (install_name.clone(), version.clone());
                            if seen.insert(key) {
                                out.push(MachODylibInfo {
                                    install_name,
                                    library_name: base,
                                    current_version: version,
                                });
                            }
                        }
                    }
                }
            }
            off += cmdsize;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_auditable_json_and_elf64_dep_v0_section() {
        let payload = br#"{"packages":[{"name":"openssl-sys","version":"0.9.102","source":"crates.io"},{"name":"my-app","version":"0.1.0","source":"local"}]}"#;
        let inventory = parse_cargo_auditable_json(payload).expect("valid json");
        assert_eq!(inventory.unreadable, 0);
        let crates = inventory.crates;
        assert_eq!(crates.len(), 2);
        assert_eq!(crates[0].name, "openssl-sys");
        assert_eq!(crates[0].version, "0.9.102");
        assert_eq!(crates[0].source, "crates.io");

        // Build minimal ELF64 LE with `.shstrtab` (index 1) and `.dep-v0` (index 2).
        let shstrtab = b"\0.shstrtab\0.dep-v0\0";
        let shstrtab_off = 64usize;
        let dep_off = shstrtab_off + shstrtab.len();
        let shoff = dep_off + payload.len();
        let mut elf = vec![0u8; shoff + 3 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());
        elf[shstrtab_off..dep_off].copy_from_slice(shstrtab);
        elf[dep_off..shoff].copy_from_slice(payload);

        // Section 1: .shstrtab
        let s1 = shoff + 64;
        elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 24..s1 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
        elf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        // Section 2: .dep-v0
        let s2 = shoff + 128;
        elf[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
        elf[s2 + 24..s2 + 32].copy_from_slice(&(dep_off as u64).to_le_bytes());
        elf[s2 + 32..s2 + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());

        assert_eq!(extract_dep_v0_section(&elf), Some(payload.as_slice()));
    }

    /// A `cargo-auditable` payload listing `count` well-formed crates.
    fn auditable_payload(count: usize) -> Vec<u8> {
        let packages: Vec<String> = (0..count)
            .map(|i| format!(r#"{{"name":"c{i}","version":"1.0.0"}}"#))
            .collect();
        format!(r#"{{"packages":[{}]}}"#, packages.join(",")).into_bytes()
    }

    #[test]
    fn cargo_auditable_entries_without_a_usable_name_or_version_are_counted() {
        // An entry with nothing to name or version it cannot be asked about:
        // counted, never dropped without a word.
        let payload = br#"{"packages":[{"name":"openssl-sys","version":"0.9.102"},{"name":"libc","version":" "},{"version":"1.0.0"},7,{"name":"regex","version":"1.10.4"}]}"#;
        let inventory = parse_cargo_auditable_json(payload).expect("valid json");
        assert_eq!(inventory.unreadable, 3);
        assert_eq!(inventory.crates.len(), 2);
        assert_eq!(inventory.crates[0].name, "openssl-sys");
        assert_eq!(inventory.crates[1].name, "regex");
    }

    #[test]
    fn an_oversized_cargo_auditable_payload_is_an_error_not_a_shorter_list() {
        let at_cap = parse_cargo_auditable_json(&auditable_payload(MAX_AUDITABLE_CRATES))
            .expect("a payload at the cap is read in full");
        assert_eq!(at_cap.crates.len(), MAX_AUDITABLE_CRATES);
        assert_eq!(at_cap.unreadable, 0);
        // Over the cap the whole payload is refused, so the scan says so
        // instead of reporting a list with its end cut off.
        let error = parse_cargo_auditable_json(&auditable_payload(MAX_AUDITABLE_CRATES + 1))
            .expect_err("a payload over the cap is not read");
        assert_eq!(
            error,
            "cargo-auditable payload lists more than 10000 packages: not read"
        );
    }

    #[test]
    fn an_elf_whose_section_table_offset_would_wrap_is_refused() {
        // The section table offset is the file's to choose; adding a field
        // offset to one near `u64::MAX` must give `None`, not wrap around
        // to a small offset that happens to fall inside the file.
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&1u16.to_le_bytes());
        elf[62..64].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(extract_dep_v0_section(&elf), None);
    }

    #[test]
    fn extracts_pe_vs_version_info_fields() {
        let mut pe = b"MZ".to_vec();
        pe.resize(128, 0);
        pe.extend_from_slice(&encode_utf16le_with_nul("StringFileInfo"));
        pe.extend_from_slice(&encode_utf16le_with_nul("ProductName"));
        pe.extend_from_slice(&[0, 0]); // 4-byte align pad
        pe.extend_from_slice(&encode_utf16le_with_nul("libcurl"));
        pe.extend_from_slice(&encode_utf16le_with_nul("ProductVersion"));
        pe.extend_from_slice(&encode_utf16le_with_nul("8.7.1"));

        let info = extract_pe_version_info(&pe).expect("pe version info");
        assert_eq!(info.product_name.as_deref(), Some("libcurl"));
        assert_eq!(info.product_version.as_deref(), Some("8.7.1"));
    }

    #[test]
    fn extracts_macho_lc_id_dylib_version() {
        let mut macho = vec![0u8; 32];
        macho[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 LE
        macho[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        let install = b"/usr/lib/libssl.3.dylib\0";
        let cmdsize = 24 + install.len();
        macho.extend_from_slice(&0x0du32.to_le_bytes()); // LC_ID_DYLIB
        macho.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        macho.extend_from_slice(&24u32.to_le_bytes()); // name offset
        macho.extend_from_slice(&0u32.to_le_bytes()); // timestamp
                                                      // current_version: 3.2.1 -> (3 << 16) | (2 << 8) | 1
        let ver = (3u32 << 16) | (2u32 << 8) | 1u32;
        macho.extend_from_slice(&ver.to_le_bytes());
        macho.extend_from_slice(&ver.to_le_bytes());
        macho.extend_from_slice(install);

        let dylibs = extract_macho_dylib_info(&macho);
        assert_eq!(dylibs.len(), 1);
        assert_eq!(dylibs[0].library_name, "libssl");
        assert_eq!(dylibs[0].current_version, "3.2.1");
    }
}
