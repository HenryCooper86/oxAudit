//! Reading the ELF package-metadata note.
//!
//! Debian, Fedora and others stamp binaries with a `.note.package` entry — the
//! [ELF package metadata] convention: owner `FDO`, type `0xcafe1a7e`, and a
//! JSON payload naming the package and version the binary was built from.
//!
//! This matters more than it sounds. String signatures are inference: they
//! guess a component from text that happens to be embedded. The note is a
//! *statement by the builder*, and it is present in libraries that carry no
//! usable version string at all — zstd, sqlite3, pcre2, liblzma each have
//! nothing but ELF symbol tags, and a signature for them would be a guess. It
//! is also what lets grype find anything in a stripped root filesystem, which
//! is why grype found eleven components there and not zero.
//!
//! Neither cve-bin-tool nor a plain strings pass reads this note structurally.
//!
//! [ELF package metadata]: https://systemd.io/ELF_PACKAGE_METADATA/

use serde::Deserialize;

/// `FDO` note type carrying package metadata.
const NOTE_TYPE_PACKAGE: u32 = 0xcafe_1a7e;
const NOTE_OWNER: &[u8] = b"FDO";
const PT_NOTE: u32 = 4;

/// What the builder declared about this binary.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PackageNote {
    /// Package name, e.g. `libzstd`.
    pub name: String,
    /// Package version, e.g. `1.5.7+dfsg-1`.
    #[serde(default)]
    pub version: String,
    /// `deb`, `rpm`, …
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub os: String,
}

/// Strip a distribution's packaging from a version so it can be compared with
/// upstream advisories.
///
/// `1:8.14.1-2+deb13u4` is Debian's name for upstream `8.14.1`. Advisory feeds
/// key on the upstream number, so leaving the epoch and revision attached is
/// how a component silently fails to match any CVE at all — which is exactly
/// the defect that makes grype's `mariadb 1:11.8.6-0+deb13u1` and
/// cve-bin-tool's `11.8.6` fail to merge into one row.
///
/// The revision follows the final hyphen, as dpkg splits a version, because
/// the upstream number may hold hyphens of its own: `1.0-rc1-1` is the
/// pre-release `1.0-rc1`, not the later release `1.0`.
pub fn upstream_version(raw: &str) -> String {
    let without_epoch = raw.split_once(':').map(|(_, rest)| rest).unwrap_or(raw);
    let without_revision = without_epoch
        .rsplit_once('-')
        .map_or(without_epoch, |(upstream, _)| upstream);
    let cut = without_revision.find('+').unwrap_or(without_revision.len());
    let upstream = without_revision[..cut].trim();
    // `~` sorts before the release. A pre-release after it (`1.0~rc1`) is
    // part of the upstream number and stays, so it never merges with `1.0`;
    // a repack or backport tag (`~dfsg`, `~ds1`, `~22.04`, `~bpo12`) is
    // packaging and goes.
    match upstream.split_once('~') {
        Some((release, tag)) if !is_prerelease_tag(tag) => release.to_string(),
        _ => upstream.to_string(),
    }
}

fn is_prerelease_tag(tag: &str) -> bool {
    let tag = tag.to_ascii_lowercase();
    ["rc", "alpha", "beta", "pre", "dev"].iter().any(|word| {
        tag.strip_prefix(word).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit() || c == '.')
        })
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    little_endian: bool,
}

impl<'a> Reader<'a> {
    fn u16_at(&self, offset: usize) -> Option<u16> {
        let raw: [u8; 2] = self
            .bytes
            .get(offset..offset.checked_add(2)?)?
            .try_into()
            .ok()?;
        Some(if self.little_endian {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    }

    fn u32_at(&self, offset: usize) -> Option<u32> {
        let raw: [u8; 4] = self
            .bytes
            .get(offset..offset.checked_add(4)?)?
            .try_into()
            .ok()?;
        Some(if self.little_endian {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }

    fn u64_at(&self, offset: usize) -> Option<u64> {
        let raw: [u8; 8] = self
            .bytes
            .get(offset..offset.checked_add(8)?)?
            .try_into()
            .ok()?;
        Some(if self.little_endian {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        })
    }
}

/// Round up to the next 4-byte boundary, as the note format requires.
fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|v| v & !3)
}

/// Find the package note in an ELF image, if it has one.
///
/// Every field is bounds-checked against the buffer: the input is an untrusted
/// firmware image, and a truncated or hostile header must produce `None`, not
/// a panic in a scan the user cannot finish.
pub fn read(bytes: &[u8]) -> Option<PackageNote> {
    if !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    let is_64 = match bytes.get(4)? {
        2 => true,
        1 => false,
        _ => return None,
    };
    let little_endian = match bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let reader = Reader {
        bytes,
        little_endian,
    };

    let (phoff, phentsize_at, phnum_at) = if is_64 {
        (reader.u64_at(0x20)? as usize, 0x36, 0x38)
    } else {
        (reader.u32_at(0x1c)? as usize, 0x2a, 0x2c)
    };
    let phentsize = reader.u16_at(phentsize_at)? as usize;
    let phnum = reader.u16_at(phnum_at)? as usize;
    if phentsize == 0 {
        return None;
    }

    for index in 0..phnum {
        let header = phoff.checked_add(index.checked_mul(phentsize)?)?;
        if reader.u32_at(header)? != PT_NOTE {
            continue;
        }
        let (offset, size) = if is_64 {
            (
                reader.u64_at(header + 0x08)? as usize,
                reader.u64_at(header + 0x20)? as usize,
            )
        } else {
            (
                reader.u32_at(header + 0x04)? as usize,
                reader.u32_at(header + 0x10)? as usize,
            )
        };
        let end = offset.checked_add(size)?;
        // A segment that runs past the file is truncated, not shorter.
        let Some(segment) = bytes.get(offset..end) else {
            continue;
        };
        if let Some(note) = scan_notes(segment, little_endian) {
            return Some(note);
        }
    }
    None
}

fn scan_notes(segment: &[u8], little_endian: bool) -> Option<PackageNote> {
    let reader = Reader {
        bytes: segment,
        little_endian,
    };
    let mut cursor = 0usize;
    // Every declared extent, the padding included, must lie inside the
    // segment. A note that runs past it is truncated, not shorter, and
    // nothing after it can be located.
    while segment.get(cursor..cursor.checked_add(12)?).is_some() {
        let name_size = reader.u32_at(cursor)? as usize;
        let desc_size = reader.u32_at(cursor + 4)? as usize;
        let note_type = reader.u32_at(cursor + 8)?;
        let body = &segment[cursor + 12..];
        let name = body.get(..name_size)?;
        let after_name = body.get(align4(name_size)?..)?;
        let desc = after_name.get(..desc_size)?;
        let after_desc = after_name.get(align4(desc_size)?..)?;
        cursor = segment.len() - after_desc.len();

        let owner = name.split(|&b| b == 0).next().unwrap_or_default();
        if note_type == NOTE_TYPE_PACKAGE && owner == NOTE_OWNER {
            let json = desc.split(|&b| b == 0).next().unwrap_or_default();
            let parsed: PackageNote = serde_json::from_slice(json).ok()?;
            if parsed.name.trim().is_empty() {
                return None;
            }
            return Some(parsed);
        }
    }
    None
}

/// Build a 64-bit little-endian ELF carrying one PT_NOTE segment. Test
/// support for the image scanner as well as this module.
#[doc(hidden)]
pub fn encode_elf_with_note_for_tests(owner: &[u8], note_type: u32, payload: &[u8]) -> Vec<u8> {
    let mut note = Vec::new();
    let mut owner_field = owner.to_vec();
    owner_field.push(0);
    note.extend_from_slice(&(owner_field.len() as u32).to_le_bytes());
    note.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    note.extend_from_slice(&note_type.to_le_bytes());
    note.extend_from_slice(&owner_field);
    while note.len() % 4 != 0 {
        note.push(0);
    }
    note.extend_from_slice(payload);
    while note.len() % 4 != 0 {
        note.push(0);
    }

    let phoff = 0x40usize;
    let phentsize = 56usize;
    let note_offset = phoff + phentsize;

    let mut elf = vec![0u8; note_offset];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
    elf[0x36..0x38].copy_from_slice(&(phentsize as u16).to_le_bytes());
    elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());

    elf[phoff..phoff + 4].copy_from_slice(&PT_NOTE.to_le_bytes());
    elf[phoff + 0x08..phoff + 0x10].copy_from_slice(&(note_offset as u64).to_le_bytes());
    elf[phoff + 0x20..phoff + 0x28].copy_from_slice(&(note.len() as u64).to_le_bytes());

    elf.extend_from_slice(&note);
    elf
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::encode_elf_with_note_for_tests as elf_with_note;

    const REAL_PAYLOAD: &[u8] = br#"{"type":"deb","os":"Debian","name":"libzstd","version":"1.5.7+dfsg-1","architecture":"arm64","debugInfoUrl":"https://debuginfod.debian.net"}"#;

    #[test]
    fn a_package_note_is_read_from_an_elf() {
        // The payload is the exact note found in Debian's libzstd.so.1.5.7,
        // which is a library that carries no version string at all.
        let elf = elf_with_note(b"FDO", NOTE_TYPE_PACKAGE, REAL_PAYLOAD);
        let note = read(&elf).expect("note is present");
        assert_eq!(note.name, "libzstd");
        assert_eq!(note.version, "1.5.7+dfsg-1");
        assert_eq!(note.kind, "deb");
    }

    #[test]
    fn notes_from_other_owners_are_ignored() {
        // Every ELF has GNU build-id notes. Reading one as package metadata
        // would attribute a random hash to a component name.
        let elf = elf_with_note(b"GNU", 3, b"\x01\x02\x03\x04");
        assert_eq!(read(&elf), None);
    }

    #[test]
    fn a_matching_owner_with_the_wrong_type_is_ignored() {
        let elf = elf_with_note(b"FDO", 1, REAL_PAYLOAD);
        assert_eq!(read(&elf), None);
    }

    #[test]
    fn a_truncated_elf_yields_nothing_rather_than_a_partial_note() {
        // Firmware images are untrusted input. A file that stops anywhere
        // inside a declared extent holds no complete note, and what is left
        // must not be read as a shorter one: cutting only the padding after
        // the JSON leaves a payload that still parses.
        let elf = elf_with_note(b"FDO", NOTE_TYPE_PACKAGE, REAL_PAYLOAD);
        for cut in 0..elf.len() {
            assert_eq!(read(&elf[..cut]), None, "truncated to {cut} bytes");
        }
        assert_eq!(read(&elf).map(|note| note.name), Some("libzstd".into()));
    }

    /// One note entry whose header declares `name_size` and `desc_size`,
    /// followed by exactly the bytes supplied.
    fn note_entry(name_size: u32, desc_size: u32, body: &[u8]) -> Vec<u8> {
        let mut entry = Vec::new();
        entry.extend_from_slice(&name_size.to_le_bytes());
        entry.extend_from_slice(&desc_size.to_le_bytes());
        entry.extend_from_slice(&NOTE_TYPE_PACKAGE.to_le_bytes());
        entry.extend_from_slice(body);
        entry
    }

    #[test]
    fn a_note_declaring_more_than_the_segment_holds_is_not_shortened_to_fit() {
        // Clamping a declared extent to the bytes present would read an
        // intact prefix as the whole payload.
        let json = br#"{"type":"deb","name":"libzstd","version":"1.0-rc1-1"}"#;
        let padding = (4 - json.len() % 4) % 4;
        assert!(
            padding > 0,
            "the payload must need padding for this test to matter"
        );
        let mut complete = Vec::new();
        complete.extend_from_slice(b"FDO\0");
        complete.extend_from_slice(json);
        complete.resize(complete.len() + padding, 0);
        assert_eq!(
            scan_notes(&note_entry(4, json.len() as u32, &complete), true).map(|note| note.version),
            Some("1.0-rc1-1".into()),
            "a note with its padding is read"
        );
        let mut unpadded = Vec::new();
        unpadded.extend_from_slice(b"FDO\0");
        unpadded.extend_from_slice(json);
        assert_eq!(
            scan_notes(&note_entry(4, json.len() as u32, &unpadded), true),
            None,
            "the descriptor's padding is missing"
        );
        assert_eq!(
            scan_notes(&note_entry(4, json.len() as u32 + 4, &complete), true),
            None,
            "the descriptor declares more than the segment holds"
        );
        assert_eq!(
            scan_notes(&note_entry(64, json.len() as u32, &complete), true),
            None,
            "the name declares more than the segment holds"
        );
    }

    #[test]
    fn a_header_claiming_an_absurd_note_size_is_survivable() {
        let mut elf = elf_with_note(b"FDO", NOTE_TYPE_PACKAGE, REAL_PAYLOAD);
        let phoff = 0x40;
        elf[phoff + 0x20..phoff + 0x28].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = read(&elf);
    }

    /// Found by the `package_metadata` fuzz target: a program-header offset
    /// at the top of the address space overflowed the field read's end
    /// offset, a panic in any build with overflow checks.
    #[test]
    fn a_program_header_offset_near_the_address_limit_is_not_a_panic() {
        let mut elf = vec![0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[0x20..0x28].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(read(&elf), None);
    }

    #[test]
    fn a_non_elf_file_is_not_examined() {
        assert_eq!(read(b"MZ\x90\x00 not an elf"), None);
        assert_eq!(read(b""), None);
    }

    #[test]
    fn the_distribution_packaging_is_stripped_from_the_version() {
        // Advisory feeds key on the upstream number. Leaving Debian's epoch and
        // revision attached is why the same component reported by two scanners
        // fails to merge into one row.
        assert_eq!(upstream_version("1.5.7+dfsg-1"), "1.5.7");
        assert_eq!(upstream_version("1:8.14.1-2+deb13u4"), "8.14.1");
        assert_eq!(upstream_version("3.5.6-1~deb13u2"), "3.5.6");
        assert_eq!(upstream_version("2.44-3"), "2.44");
        assert_eq!(upstream_version("1:11.8.6-0+deb13u1"), "11.8.6");
        // A `~` pre-release is part of the upstream version: `1.0~rc1` sorts
        // before `1.0` and must not merge with it.
        assert_eq!(upstream_version("1.0~rc1-1"), "1.0~rc1");
        assert_eq!(upstream_version("253~rc2-1.fc38"), "253~rc2");
        assert_eq!(upstream_version("2.0~beta2"), "2.0~beta2");
        assert_eq!(upstream_version("4.0~alpha.1-1"), "4.0~alpha.1");
        // Repack and backport tags after `~` are packaging, not upstream:
        // they would stop the component merging with what binaries print.
        assert_eq!(upstream_version("1.2.3~dfsg-1"), "1.2.3");
        assert_eq!(upstream_version("2.4.48~ds1-1"), "2.4.48");
        assert_eq!(upstream_version("1.2~22.04.1"), "1.2");
        assert_eq!(upstream_version("5.1~bpo12+1"), "5.1");
        assert_eq!(upstream_version("3.0~precise1"), "3.0");
    }

    #[test]
    fn a_hyphenated_pre_release_is_not_collapsed_into_its_release() {
        // dpkg splits at the final hyphen, so the upstream number may hold
        // hyphens of its own. Cutting at the first one turned the installed
        // pre-release `1.0-rc1` into the later release `1.0`.
        assert_eq!(upstream_version("1.0-rc1-1"), "1.0-rc1");
        assert_eq!(upstream_version("1.0-rc1-1~deb13u1"), "1.0-rc1");
        assert_eq!(upstream_version("1.0-rc1+dfsg-1"), "1.0-rc1");
        assert_eq!(upstream_version("1:1.0-RC1-1"), "1.0-RC1");
        assert_eq!(upstream_version("1.0.0-alpha.2-3"), "1.0.0-alpha.2");
        // A revision that is only a revision still goes.
        assert_eq!(upstream_version("1.2.3-4"), "1.2.3");
        assert_eq!(upstream_version("1.2.3-4.fc38"), "1.2.3");
        // With no revision the whole version is upstream.
        assert_eq!(upstream_version("1.2.3"), "1.2.3");
        assert_eq!(upstream_version("1.0~rc1"), "1.0~rc1");
        assert_eq!(upstream_version("1.2.3+dfsg1"), "1.2.3");
        assert_eq!(upstream_version("1:2.0~beta2"), "2.0~beta2");
    }

    #[test]
    fn a_plain_upstream_version_survives_stripping_unchanged() {
        assert_eq!(upstream_version("3.0.2"), "3.0.2");
        assert_eq!(upstream_version("1.38.0"), "1.38.0");
    }
}
