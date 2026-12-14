//! The paginated PDF layout shared by every report oxAudit writes.

use printpdf::{
    Color, FontId, Mm, Op, ParsedFont, PdfDocument, PdfFontHandle, PdfPage, PdfSaveOptions, Point,
    Pt, Rgb, TextItem,
};

#[derive(Clone, Copy)]
pub(super) enum PdfStyle {
    Title,
    Heading,
    Body,
    Muted,
    Status,
}

pub(super) struct PdfLine {
    pub text: String,
    pub style: PdfStyle,
}

// This bundled, static TrueType face works offline on every supported platform.
// Source, transformation recipe, coverage limits, and OFL are in assets/fonts/README.md.
pub(super) const PDF_FONT: &[u8] =
    include_bytes!("../../../assets/fonts/oxAuditSansSC-Regular.ttf");
pub(super) const PDF_TEXT_WIDTH_PT: f32 = 174.0 * 72.0 / 25.4;

impl PdfStyle {
    fn size(self) -> f32 {
        match self {
            Self::Title => 24.0,
            Self::Heading => 11.0,
            Self::Body => 9.2,
            Self::Muted => 8.4,
            Self::Status => 9.0,
        }
    }

    fn height(self) -> f32 {
        match self {
            Self::Title => 13.0,
            Self::Heading => 8.0,
            _ => 6.0,
        }
    }
}

/// `header` is printed on every page; `document_id` in every footer.
pub(super) fn render_pdf(
    title: &str,
    header: &str,
    document_id: &str,
    lines: &[PdfLine],
) -> Result<Vec<u8>, String> {
    const TOP: f32 = 267.0;
    const BOTTOM: f32 = 24.0;
    let font = ParsedFont::from_bytes(PDF_FONT, 0, &mut Vec::new())
        .ok_or_else(|| "PDF export could not load its bundled font".to_string())?;
    let lines = layout_pdf_lines(&font, lines)?;
    // IDs also appear in the footer and must not bypass glyph validation.
    pdf_text_width(&font, document_id, 7.5)?;
    let mut document = PdfDocument::new(title);
    let font_id = document.add_font(&font);
    let mut page_lines: Vec<Vec<&PdfLine>> = vec![Vec::new()];
    let mut y = TOP;
    for line in &lines {
        let height = line.style.height();
        let heading_needs_detail_space = matches!(line.style, PdfStyle::Heading) && y < 72.0;
        if y - height < BOTTOM || heading_needs_detail_space {
            page_lines.push(Vec::new());
            y = TOP;
        }
        page_lines.last_mut().unwrap().push(line);
        y -= height;
    }
    let total = page_lines.len();
    let mut pages = Vec::with_capacity(total);
    for (index, page) in page_lines.into_iter().enumerate() {
        let mut ops = Vec::new();
        text_op(
            &mut ops,
            header,
            18.0,
            284.0,
            8.0,
            &font_id,
            (0.13, 0.29, 0.52),
        );
        let footer = format!("{} | Page {} of {}", document_id, index + 1, total);
        if pdf_text_width(&font, &footer, 7.5)? > PDF_TEXT_WIDTH_PT {
            return Err("PDF document identifier is too long for the page footer".into());
        }
        text_op(
            &mut ops,
            &footer,
            18.0,
            12.0,
            7.5,
            &font_id,
            (0.40, 0.44, 0.52),
        );
        let mut y = TOP;
        for line in page {
            let color = match line.style {
                PdfStyle::Title => (0.08, 0.16, 0.28),
                PdfStyle::Heading => (0.13, 0.29, 0.52),
                PdfStyle::Body => (0.10, 0.13, 0.19),
                PdfStyle::Muted => (0.40, 0.44, 0.52),
                PdfStyle::Status => (0.55, 0.28, 0.05),
            };
            if !line.text.is_empty() {
                text_op(
                    &mut ops,
                    &line.text,
                    18.0,
                    y,
                    line.style.size(),
                    &font_id,
                    color,
                );
            }
            y -= line.style.height();
        }
        pages.push(PdfPage::new(Mm(210.0), Mm(297.0), ops));
    }
    let mut warnings = Vec::new();
    let bytes = document
        .with_pages(pages)
        .save(&PdfSaveOptions::default(), &mut warnings);
    if let Some(error) = warnings
        .iter()
        .find(|warning| warning.severity == printpdf::PdfParseErrorSeverity::Error)
    {
        return Err(format!("PDF export failed: {}", error.msg));
    }
    // printpdf 0.8 writes Info/Title as an unmarked UTF-8 literal. PDF readers
    // interpret that as PDFDocEncoding, so encode this metadata as UTF-16BE.
    let mut pdf =
        lopdf::Document::load_mem(&bytes).map_err(|error| format!("PDF export: {error}"))?;
    let info_id = pdf
        .trailer
        .get(b"Info")
        .and_then(lopdf::Object::as_reference)
        .map_err(|error| format!("PDF metadata: {error}"))?;
    pdf.get_dictionary_mut(info_id)
        .map_err(|error| format!("PDF metadata: {error}"))?
        .set("Title", lopdf::text_string(title));
    let drawn = lines
        .iter()
        .map(|line| line.text.as_str())
        .chain([header, document_id, " | Page of 0123456789"])
        .flat_map(str::chars)
        .filter_map(|character| font.lookup_glyph_index(character as u32))
        .collect();
    shrink_fonts(&mut pdf, &drawn);
    let mut bytes = Vec::new();
    pdf.save_to(&mut bytes)
        .map_err(|error| format!("PDF export: {error}"))?;
    Ok(bytes)
}

/// Cut each embedded font to the glyphs on the pages. A font this cannot read
/// is kept whole: a large report is better than a broken one.
fn shrink_fonts(pdf: &mut lopdf::Document, drawn: &std::collections::BTreeSet<u16>) {
    for object in pdf.objects.values_mut() {
        let lopdf::Object::Stream(stream) = object else {
            continue;
        };
        if !stream.dict.has(b"Length1") {
            continue;
        }
        let Some(small) = stream
            .get_plain_content()
            .ok()
            .and_then(|font| super::font_subset::subset(&font, drawn))
        else {
            continue;
        };
        stream.dict.set("Length1", small.len() as i64);
        stream.set_plain_content(small);
        // Failing to compress leaves a valid, larger stream.
        let _ = stream.compress();
    }
}

fn text_op(
    ops: &mut Vec<Op>,
    text: &str,
    x: f32,
    y: f32,
    size: f32,
    font: &FontId,
    color: (f32, f32, f32),
) {
    ops.extend([
        Op::StartTextSection,
        Op::SetTextCursor {
            pos: Point::new(Mm(x), Mm(y)),
        },
        Op::SetFont {
            size: Pt(size),
            font: PdfFontHandle::External(font.clone()),
        },
        Op::SetFillColor {
            col: Color::Rgb(Rgb {
                r: color.0,
                g: color.1,
                b: color.2,
                icc_profile: None,
            }),
        },
        Op::ShowText {
            items: vec![TextItem::Text(text.to_owned())],
        },
        Op::EndTextSection,
    ]);
}

pub(super) fn push_paragraphs(lines: &mut Vec<PdfLine>, value: &str, style: PdfStyle) {
    lines.extend(value.lines().map(|paragraph| PdfLine {
        text: paragraph.into(),
        style,
    }));
}

fn pdf_character_width(font: &ParsedFont, character: char, size: f32) -> Result<f32, String> {
    // This renderer places individual glyphs. Combining marks, variation selectors,
    // and format controls require shaping or bidi handling we do not yet provide.
    let needs_shaping = matches!(character as u32,
        0x00ad | 0x0300..=0x036f | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff |
        0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f |
        0x20d0..=0x20ff | 0x302a..=0x302f | 0x3099..=0x309a | 0xfe00..=0xfe0f | 0xfe20..=0xfe2f |
        0xe0100..=0xe01ef);
    let glyph = font
        .lookup_glyph_index(character as u32)
        .filter(|glyph| *glyph != 0);
    if needs_shaping || character as u32 > 0xffff || character.is_control() || glyph.is_none() {
        return Err(format!(
            "PDF export does not support character U+{:04X} ({character:?}) with its bundled font and text layout; use HTML or JSON to preserve this text.",
            character as u32
        ));
    }
    // The font parser exposes hmtx advances, including blank glyphs, so spaces
    // contribute their full width to the page margins.
    let advance = font
        .get_glyph_width(glyph.unwrap())
        .ok_or_else(|| "PDF font has invalid horizontal metrics".to_string())?;
    Ok(advance as f32 / font.units_per_em as f32 * size)
}

pub(super) fn pdf_text_width(font: &ParsedFont, text: &str, size: f32) -> Result<f32, String> {
    text.chars()
        .map(|character| pdf_character_width(font, character, size))
        .sum()
}

pub(super) fn layout_pdf_lines(
    font: &ParsedFont,
    lines: &[PdfLine],
) -> Result<Vec<PdfLine>, String> {
    let mut result = Vec::new();
    for line in lines {
        // Every field, including headings and organization, follows the same measured
        // layout. Character boundaries handle Chinese and long unbroken evidence paths.
        for paragraph in line.text.split('\n') {
            let mut current = String::new();
            let mut width = 0.0;
            for character in
                paragraph
                    .trim_end_matches('\r')
                    .chars()
                    .map(|c| if c == '\t' { ' ' } else { c })
            {
                let advance = pdf_character_width(font, character, line.style.size())?;
                while width + advance > PDF_TEXT_WIDTH_PT && !current.is_empty() {
                    let carry = if let Some(space) = current.rfind(' ').filter(|index| *index > 0) {
                        let carry = current.split_off(space + 1);
                        current.pop();
                        carry
                    } else {
                        String::new()
                    };
                    result.push(PdfLine {
                        text: current,
                        style: line.style,
                    });
                    current = carry;
                    width = pdf_text_width(font, &current, line.style.size())?;
                }
                // A space at a wrap boundary is represented by the line break.
                if character == ' ' && current.is_empty() {
                    continue;
                }
                current.push(character);
                width += advance;
            }
            result.push(PdfLine {
                text: current,
                style: line.style,
            });
        }
    }
    Ok(result)
}

/// Replace characters the bundled font cannot set with a visible `U+XXXX`
/// marker, and say how many. A report quotes other people's code, where one
/// emoji must not cost the reader the whole document.
pub(super) fn substitute_unsupported(lines: &mut [PdfLine]) -> Result<usize, String> {
    let font = ParsedFont::from_bytes(PDF_FONT, 0, &mut Vec::new())
        .ok_or_else(|| "PDF export could not load its bundled font".to_string())?;
    let mut replaced = 0;
    for line in lines {
        let supported = |character: char| {
            matches!(character, '\n' | '\r' | '\t')
                || pdf_character_width(&font, character, 9.0).is_ok()
        };
        if line.text.chars().all(supported) {
            continue;
        }
        let mut text = String::with_capacity(line.text.len());
        for character in line.text.chars() {
            if supported(character) {
                text.push(character);
            } else {
                replaced += 1;
                text.push_str(&format!("[U+{:04X}]", character as u32));
            }
        }
        line.text = text;
    }
    Ok(replaced)
}
