//! Minimal JPEG frame-header dimensions (#160).
//!
//! `Page.captureScreenshot` returns only the base64 bytes of a JPEG still, no
//! width or height. The clip Hans sends may be larger than the viewport, so
//! the delivered image is not necessarily the requested size and reporting
//! the configured maximum would be a wrong value. This parser reads the first
//! frame header (SOF) and returns the encoded pixel size, or `None` when the
//! bytes are not a JPEG with a readable frame header. Callers must publish
//! "unknown" (never a guess) in that case.

/// Width and height of the encoded JPEG frame, read from its SOF marker.
///
/// No image data is decoded; the parser only walks the marker segments up to
/// the start of scan. Malformed, truncated and non-JPEG input returns `None`.
pub fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut index = 2;
    while index + 1 < bytes.len() {
        if bytes[index] != 0xFF {
            return None;
        }
        // Fill bytes (0xFF) may precede the marker code.
        let mut marker_index = index + 1;
        while marker_index < bytes.len() && bytes[marker_index] == 0xFF {
            marker_index += 1;
        }
        let marker = *bytes.get(marker_index)?;
        index = marker_index + 1;
        match marker {
            // Standalone markers carry no length field.
            0x01 | 0xD0..=0xD7 => continue,
            // Start of image, end of image, start of scan: no SOF follows.
            0xD8..=0xDA => return None,
            _ => {}
        }
        let length = u16::from_be_bytes([*bytes.get(index)?, *bytes.get(index + 1)?]) as usize;
        if length < 2 || index + length > bytes.len() {
            return None;
        }
        // SOF0..SOF15 except DHT (C4), JPG (C8) and DAC (CC) are frame
        // headers; their payload starts with precision, height, width.
        if matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            if length < 7 {
                return None;
            }
            let height = u16::from_be_bytes([bytes[index + 3], bytes[index + 4]]) as u32;
            let width = u16::from_be_bytes([bytes[index + 5], bytes[index + 6]]) as u32;
            if width == 0 || height == 0 {
                return None;
            }
            return Some((width, height));
        }
        index += length;
    }
    None
}

/// The `(width, height)` pair published for a captured JPEG: the encoded size
/// when the frame header is readable, both `None` (an explicit `null`) when it
/// is not - never a guessed dimension (#160).
pub fn jpeg_dimension_fields(bytes: &[u8]) -> (Option<u32>, Option<u32>) {
    match jpeg_dimensions(bytes) {
        Some((width, height)) => (Some(width), Some(height)),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::{jpeg_dimension_fields, jpeg_dimensions};

    /// A structurally valid JPEG marker stream: SOI, APP0, SOF0, EOI.
    fn jpeg_with_frame_header(width: u16, height: u16) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8];
        // APP0/JFIF.
        bytes.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        bytes.extend_from_slice(b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        // SOF0: length 17, precision 8, height, width, three components.
        let mut sof = vec![0xFF, 0xC0, 0x00, 0x11, 8];
        sof.extend_from_slice(&height.to_be_bytes());
        sof.extend_from_slice(&width.to_be_bytes());
        sof.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        bytes.extend_from_slice(&sof);
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        bytes
    }

    #[test]
    fn reads_the_encoded_size_from_the_frame_header() {
        assert_eq!(
            jpeg_dimensions(&jpeg_with_frame_header(800, 600)),
            Some((800, 600))
        );
        assert_eq!(
            jpeg_dimensions(&jpeg_with_frame_header(1280, 720)),
            Some((1280, 720))
        );
    }

    #[test]
    fn skips_non_frame_segments_before_the_header() {
        let mut bytes = jpeg_with_frame_header(640, 360);
        // Insert a DHT (C4) segment right after SOI: it is not a frame header.
        let dht = [0xFF, 0xC4, 0x00, 0x04, 0x00, 0x00];
        bytes.splice(2..2, dht);
        assert_eq!(jpeg_dimensions(&bytes), Some((640, 360)));
    }

    #[test]
    fn rejects_non_jpeg_truncated_and_headerless_input() {
        assert_eq!(jpeg_dimensions(b""), None);
        assert_eq!(jpeg_dimensions(b"\xff\xd8"), None);
        assert_eq!(jpeg_dimensions(b"not a jpeg at all"), None);
        let valid = jpeg_with_frame_header(320, 200);
        assert_eq!(jpeg_dimensions(&valid[..valid.len() - 2]), Some((320, 200)));
        // Truncated inside the frame header: no guessed size.
        assert_eq!(jpeg_dimensions(&valid[..10]), None);
        // A scan without any frame header.
        assert_eq!(
            jpeg_dimensions(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0xFF, 0xD9]),
            None
        );
    }

    #[test]
    fn unreadable_frame_headers_publish_unknown_dimensions() {
        // The capture path maps an unparsable JPEG to explicit nulls; a
        // numeric placeholder (the old 0) would contradict the event
        // contract.
        assert_eq!(jpeg_dimension_fields(b"not a jpeg"), (None, None));
        assert_eq!(jpeg_dimension_fields(b""), (None, None));
        let valid = jpeg_with_frame_header(800, 600);
        assert_eq!(
            jpeg_dimension_fields(&valid),
            (Some(800), Some(600)),
            "a readable header still yields the encoded size"
        );
        assert_eq!(
            jpeg_dimension_fields(&valid[..10]),
            (None, None),
            "a truncated header is unknown, not partially guessed"
        );
    }

    #[test]
    fn rejects_a_zero_sized_frame_header() {
        assert_eq!(jpeg_dimensions(&jpeg_with_frame_header(0, 600)), None);
        assert_eq!(jpeg_dimensions(&jpeg_with_frame_header(800, 0)), None);
    }
}
