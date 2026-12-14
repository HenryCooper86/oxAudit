//! Shrink an embedded TrueType font to the glyphs a document draws.
//!
//! The bundled face covers Chinese and is over 10 MB, which would make every
//! one-page report that large. This empties the outlines of unused glyphs and
//! drops the layout tables a PDF never reads. Glyph numbers stay as they
//! were, so the page content and the width and text maps that refer to them
//! need no change.

use std::collections::BTreeSet;

/// What a PDF viewer needs from an embedded TrueType program, plus `cmap`,
/// `OS/2`, `name` and `post`, which tools that reopen the file may read.
const KEPT: [&[u8; 4]; 13] = [
    b"OS/2", b"cmap", b"cvt ", b"fpgm", b"glyf", b"head", b"hhea", b"hmtx", b"loca", b"maxp",
    b"name", b"post", b"prep",
];

/// `None` when the font is not laid out as expected; the caller then keeps
/// the original bytes.
pub(super) fn subset(font: &[u8], glyphs: &BTreeSet<u16>) -> Option<Vec<u8>> {
    let table = |tag: &[u8; 4]| table(font, tag);
    let head = table(b"head")?;
    let loca = table(b"loca")?;
    let glyf = table(b"glyf")?;
    // Only the long `loca` format, which every font this size uses.
    if read_u16(head, 50)? != 1 {
        return None;
    }
    let count = usize::from(read_u16(table(b"maxp")?, 4)?);
    let outline = |glyph: usize| -> Option<&[u8]> {
        let start = read_u32(loca, glyph * 4)? as usize;
        let end = read_u32(loca, glyph * 4 + 4)? as usize;
        glyf.get(start..end)
    };

    // Glyph 0 is drawn for anything missing. Accented letters are often
    // composites, which need the glyphs they are made of.
    let mut wanted: BTreeSet<u16> = glyphs.clone();
    wanted.insert(0);
    let mut pending: Vec<u16> = wanted.iter().copied().collect();
    while let Some(glyph) = pending.pop() {
        for component in components(outline(usize::from(glyph))?)? {
            if wanted.insert(component) {
                pending.push(component);
            }
        }
    }

    let mut new_glyf = Vec::new();
    let mut new_loca = Vec::with_capacity((count + 1) * 4);
    for glyph in 0..count {
        new_loca.extend(u32::try_from(new_glyf.len()).ok()?.to_be_bytes());
        if wanted.contains(&u16::try_from(glyph).ok()?) {
            new_glyf.extend_from_slice(outline(glyph)?);
            new_glyf.resize(new_glyf.len().next_multiple_of(4), 0);
        }
    }
    new_loca.extend(u32::try_from(new_glyf.len()).ok()?.to_be_bytes());

    let tables: Vec<(&[u8; 4], Vec<u8>)> = KEPT
        .into_iter()
        .filter_map(|tag| {
            let bytes = match tag {
                b"glyf" => new_glyf.clone(),
                b"loca" => new_loca.clone(),
                b"head" => {
                    // The whole-file checksum no longer holds; zero means
                    // "not computed", and PDF viewers do not read it.
                    let mut head = head.to_vec();
                    head.get_mut(8..12)?.fill(0);
                    head
                }
                _ => table(tag)?.to_vec(),
            };
            Some((tag, bytes))
        })
        .collect();
    Some(assemble(font.get(..4)?, &tables))
}

fn table<'a>(font: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
    let count = usize::from(read_u16(font, 4)?);
    (0..count).find_map(|index| {
        let record = font.get(12 + index * 16..28 + index * 16)?;
        if &record[..4] != tag {
            return None;
        }
        let start = read_u32(record, 8)? as usize;
        font.get(start..start.checked_add(read_u32(record, 12)? as usize)?)
    })
}

/// The glyphs a composite outline is built from; none for a simple one.
fn components(outline: &[u8]) -> Option<Vec<u16>> {
    const WORDS: u16 = 0x0001;
    const SCALE: u16 = 0x0008;
    const MORE: u16 = 0x0020;
    const SCALE_XY: u16 = 0x0040;
    const MATRIX: u16 = 0x0080;
    let mut found = Vec::new();
    // A negative contour count marks a composite. A blank glyph is empty.
    if outline.is_empty() || read_u16(outline, 0)? & 0x8000 == 0 {
        return Some(found);
    }
    let mut at = 10;
    loop {
        let flags = read_u16(outline, at)?;
        found.push(read_u16(outline, at + 2)?);
        at += 4 + if flags & WORDS != 0 { 4 } else { 2 };
        at += match flags {
            _ if flags & SCALE != 0 => 2,
            _ if flags & SCALE_XY != 0 => 4,
            _ if flags & MATRIX != 0 => 8,
            _ => 0,
        };
        if flags & MORE == 0 {
            return Some(found);
        }
    }
}

fn assemble(version: &[u8], tables: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let count = tables.len() as u16;
    let selector = count.ilog2() as u16;
    let range = 16 << selector;
    let mut font = version.to_vec();
    for value in [count, range, selector, count * 16 - range] {
        font.extend(value.to_be_bytes());
    }
    let mut offset = 12 + tables.len() * 16;
    for (tag, bytes) in tables {
        font.extend_from_slice(*tag);
        font.extend(checksum(bytes).to_be_bytes());
        font.extend((offset as u32).to_be_bytes());
        font.extend((bytes.len() as u32).to_be_bytes());
        offset += bytes.len().next_multiple_of(4);
    }
    for (_, bytes) in tables {
        font.extend_from_slice(bytes);
        font.resize(font.len().next_multiple_of(4), 0);
    }
    font
}

fn checksum(bytes: &[u8]) -> u32 {
    bytes.chunks(4).fold(0, |sum: u32, chunk| {
        let mut word = [0; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        sum.wrapping_add(u32::from_be_bytes(word))
    })
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::super::pdf::PDF_FONT;
    use super::*;
    use printpdf::ParsedFont;

    #[test]
    fn used_glyphs_keep_their_numbers_outlines_and_parts_and_the_rest_are_emptied() {
        let font = ParsedFont::from_bytes(PDF_FONT, 0, &mut Vec::new()).unwrap();
        let glyph = |character: char| font.lookup_glyph_index(character as u32).unwrap();
        let used: BTreeSet<u16> = "Aé中".chars().map(glyph).collect();
        let small = subset(PDF_FONT, &used).unwrap();
        assert!(small.len() * 5 < PDF_FONT.len(), "{} bytes", small.len());

        let outline = |font: &[u8], glyph: u16| {
            let loca = table(font, b"loca").unwrap();
            let at = usize::from(glyph) * 4;
            let start = read_u32(loca, at).unwrap() as usize;
            let end = read_u32(loca, at + 4).unwrap() as usize;
            table(font, b"glyf").unwrap()[start..end].to_vec()
        };
        for character in "Aé中".chars() {
            let original = outline(PDF_FONT, glyph(character));
            assert!(outline(&small, glyph(character)).starts_with(&original));
            for part in components(&original).unwrap() {
                assert!(!outline(&small, part).is_empty(), "{character} lost a part");
            }
        }
        assert!(outline(&small, glyph('Z')).is_empty());

        let reread = ParsedFont::from_bytes(&small, 0, &mut Vec::new()).unwrap();
        assert_eq!(reread.lookup_glyph_index('中' as u32), Some(glyph('中')));
        assert_eq!(
            reread.get_glyph_width(glyph('A')),
            font.get_glyph_width(glyph('A'))
        );
    }

    #[test]
    fn a_font_that_is_not_understood_is_left_alone() {
        assert!(subset(b"not a font", &BTreeSet::new()).is_none());
        assert!(subset(&PDF_FONT[..4096], &BTreeSet::from([5])).is_none());
    }
}
