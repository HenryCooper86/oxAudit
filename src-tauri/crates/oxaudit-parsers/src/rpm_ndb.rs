//! Pure-Rust reader for RPM NDB (`Packages.db`) databases used by openSUSE
//! Leap 15.3+, SLE 15 SP3+, and SUSE container images.
//!
//! Layout per `rpm/lib/backend/ndb/rpmpkg.c`:
//! - 32-byte file header (occupying slots 0..2 of page 0):
//!   - `magic` (`u32 LE` = `0x506d7052` / `"RpmP"`)
//!   - `ndbversion` (`u32 LE` = `0`)
//!   - `generation` (`u32 LE`)
//!   - `slotnpages` (`u32 LE`, number of 4096-byte slot pages; 256 slots/page)
//!   - 16 unused bytes
//! - Remaining slots in the slot table (`slot_index = 2..slotnpages * 256`),
//!   each 16 bytes:
//!   - `slotmagic` (`u32 LE` = `0x746f6c53` / `"Slot"`)
//!   - `pkgidx` (`u32 LE`, 0 = free)
//!   - `blkoff` (`u32 LE`, offset in 16-byte blocks)
//!   - `blkcnt` (`u32 LE`, length in 16-byte blocks)
//! - Each active slot points to a blob at `blkoff * 16`:
//!   - `blobmagic` (`u32 LE` = `0x626f6c42` / `"Blob"`)
//!   - `pkgidx` (`u32 LE`, must match slot's `pkgidx`)
//!   - `blob_crc` (`u32 LE`)
//!   - `bloblen` (`u32 LE`, byte length of the raw RPM header blob)
//!   - `blob[0..bloblen]`

const HEADER_MAGIC: u32 = u32::from_le_bytes(*b"RpmP");
const SLOT_MAGIC: u32 = u32::from_le_bytes(*b"Slot");
const BLOB_MAGIC: u32 = u32::from_le_bytes(*b"Blob");
const PAGE_SIZE: usize = 4096;
const SLOT_SIZE: usize = 16;
const BLK_SIZE: usize = 16;
const MAX_SLOT_PAGES: usize = 4096;
const MAX_BLOBS: usize = 20_000;
const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

fn u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Extract every raw RPM header blob from an RPM NDB `Packages.db` file.
/// Returns `(blobs, skipped_corrupt)` or an error if the file header itself
/// is not a valid NDB database.
pub fn blobs_and_skipped(bytes: &[u8]) -> Result<(Vec<&[u8]>, usize), &'static str> {
    if bytes.len() < 32 {
        return Err("file is smaller than an RPM NDB header");
    }
    if u32_le(bytes, 0) != Some(HEADER_MAGIC) {
        return Err("not an RPM NDB Packages.db file");
    }
    let version = u32_le(bytes, 4).ok_or("truncated NDB version")?;
    if version != 0 {
        return Err("unsupported RPM NDB version");
    }
    let slotnpages = u32_le(bytes, 12).ok_or("truncated NDB slot page count")? as usize;
    if slotnpages == 0 || slotnpages > MAX_SLOT_PAGES {
        return Err("RPM NDB slot page count out of bounds");
    }
    let slot_table_bytes = slotnpages
        .checked_mul(PAGE_SIZE)
        .ok_or("RPM NDB slot table overflow")?;
    if slot_table_bytes > bytes.len() {
        return Err("RPM NDB file is truncated inside its slot table");
    }
    let total_slots = slot_table_bytes / SLOT_SIZE;
    let mut blobs = Vec::new();
    let mut skipped = 0usize;

    // Slots 0 and 1 hold the 32-byte file header.
    for slot_idx in 2..total_slots {
        if blobs.len() >= MAX_BLOBS {
            break;
        }
        let off = slot_idx * SLOT_SIZE;
        let Some(slot_magic) = u32_le(bytes, off) else {
            break;
        };
        if slot_magic == 0 {
            continue;
        }
        if slot_magic != SLOT_MAGIC {
            skipped += 1;
            continue;
        }
        let pkgidx = u32_le(bytes, off + 4).unwrap_or(0);
        if pkgidx == 0 {
            continue;
        }
        let blkoff = u32_le(bytes, off + 8).unwrap_or(0) as usize;
        let blkcnt = u32_le(bytes, off + 12).unwrap_or(0) as usize;
        let Some(byte_off) = blkoff.checked_mul(BLK_SIZE) else {
            skipped += 1;
            continue;
        };
        let Some(byte_cap) = blkcnt.checked_mul(BLK_SIZE) else {
            skipped += 1;
            continue;
        };
        if byte_off < slot_table_bytes
            || byte_cap < 16
            || byte_off
                .checked_add(byte_cap)
                .is_none_or(|e| e > bytes.len())
        {
            skipped += 1;
            continue;
        }
        if u32_le(bytes, byte_off) != Some(BLOB_MAGIC)
            || u32_le(bytes, byte_off + 4) != Some(pkgidx)
        {
            skipped += 1;
            continue;
        }
        let bloblen = u32_le(bytes, byte_off + 12).unwrap_or(0) as usize;
        if bloblen == 0 || bloblen > MAX_BLOB_BYTES || 16usize.saturating_add(bloblen) > byte_cap {
            skipped += 1;
            continue;
        }
        let start = byte_off + 16;
        let Some(end) = start.checked_add(bloblen) else {
            skipped += 1;
            continue;
        };
        if let Some(slice) = bytes.get(start..end) {
            blobs.push(slice);
        } else {
            skipped += 1;
        }
    }

    Ok((blobs, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_valid_ndb_blobs_and_counts_corrupt_slots() {
        let payload = b"synthetic-rpm-header-blob";
        let mut db = vec![0u8; PAGE_SIZE];
        // File header (slots 0..2)
        db[0..4].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
        db[4..8].copy_from_slice(&0u32.to_le_bytes()); // version 0
        db[8..12].copy_from_slice(&1u32.to_le_bytes()); // generation
        db[12..16].copy_from_slice(&1u32.to_le_bytes()); // 1 slot page

        // Blob placed right after the slot page at byte offset 4096 (blkoff = 256).
        let blob_off = db.len();
        let blkoff = (blob_off / BLK_SIZE) as u32;
        let raw_len = 16 + payload.len();
        let padded_len = raw_len.div_ceil(BLK_SIZE) * BLK_SIZE;
        let blkcnt = (padded_len / BLK_SIZE) as u32;

        db.extend_from_slice(&BLOB_MAGIC.to_le_bytes());
        db.extend_from_slice(&7u32.to_le_bytes()); // pkgidx = 7
        db.extend_from_slice(&0u32.to_le_bytes()); // crc
        db.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        db.extend_from_slice(payload);
        db.resize(blob_off + padded_len, 0);

        // Slot 2: valid entry pointing to pkgidx 7
        let s2 = 2 * SLOT_SIZE;
        db[s2..s2 + 4].copy_from_slice(&SLOT_MAGIC.to_le_bytes());
        db[s2 + 4..s2 + 8].copy_from_slice(&7u32.to_le_bytes());
        db[s2 + 8..s2 + 12].copy_from_slice(&blkoff.to_le_bytes());
        db[s2 + 12..s2 + 16].copy_from_slice(&blkcnt.to_le_bytes());

        // Slot 3: corrupt entry pointing past EOF
        let s3 = 3 * SLOT_SIZE;
        db[s3..s3 + 4].copy_from_slice(&SLOT_MAGIC.to_le_bytes());
        db[s3 + 4..s3 + 8].copy_from_slice(&8u32.to_le_bytes());
        db[s3 + 8..s3 + 12].copy_from_slice(&9999u32.to_le_bytes());
        db[s3 + 12..s3 + 16].copy_from_slice(&4u32.to_le_bytes());

        let (blobs, skipped) = blobs_and_skipped(&db).expect("valid ndb");
        assert_eq!(blobs, vec![payload.as_slice()]);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn rejects_non_ndb_input() {
        assert!(blobs_and_skipped(b"not an ndb file at all 0123456789012345").is_err());
    }
}
