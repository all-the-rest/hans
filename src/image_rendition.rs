//! Bounded PNG/JPEG rendition for explicitly selected image inputs. The
//! caller supplies the original resolved by the trusted asset store; this
//! module knows no paths, owners, clients, providers or transport.
use image::{
    codecs::{jpeg::JpegEncoder, png::PngEncoder},
    DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits,
};
use std::io::{self, Cursor, Write};

const MAX_ORIGINAL_BYTES: usize = 12 * 1024 * 1024;
const MAX_EDGE: u32 = 8192;
const MAX_PIXELS: u64 = 32_000_000;
const MAX_DECODE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RENDITION_EDGE: u32 = 1024;
const MAX_RENDITION_BYTES: usize = 3 * 1024 * 1024;

// Deliberately no Debug implementation containing image bytes.
pub(crate) struct ImageRendition {
    pub(crate) mime: &'static str,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenditionError {
    InputLimit,
    UnsupportedFormat,
    Decode,
    DimensionLimit,
    Encode,
}

struct CappedWriter(Vec<u8>);
impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_RENDITION_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::other("rendition exceeds output limit"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn normalize_image(original: &[u8]) -> Result<ImageRendition, RenditionError> {
    if original.is_empty() || original.len() > MAX_ORIGINAL_BYTES {
        return Err(RenditionError::InputLimit);
    }
    let format = match image::guess_format(original) {
        Ok(format @ (ImageFormat::Png | ImageFormat::Jpeg)) => format,
        _ => return Err(RenditionError::UnsupportedFormat),
    };
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_EDGE);
    limits.max_image_height = Some(MAX_EDGE);
    // Strict dimensions are additionally checked below; the decoder's own
    // allocation limit is best effort, not a process-wide memory bound.
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    let mut reader = ImageReader::with_format(Cursor::new(original), format);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(|error| match error {
        image::ImageError::Limits(_) => RenditionError::DimensionLimit,
        _ => RenditionError::Decode,
    })?;
    let (width, height) = decoder.dimensions();
    if width == 0
        || height == 0
        || width > MAX_EDGE
        || height > MAX_EDGE
        || u64::from(width) * u64::from(height) > MAX_PIXELS
        || decoder.total_bytes() > MAX_DECODE_BYTES
    {
        return Err(RenditionError::DimensionLimit);
    }
    let orientation = decoder.orientation().map_err(|_| RenditionError::Decode)?;
    let mut raster = DynamicImage::from_decoder(decoder).map_err(|_| RenditionError::Decode)?;
    raster.apply_orientation(orientation);
    if raster.width() > MAX_RENDITION_EDGE || raster.height() > MAX_RENDITION_EDGE {
        raster = raster.resize(
            MAX_RENDITION_EDGE,
            MAX_RENDITION_EDGE,
            image::imageops::FilterType::Triangle,
        );
    }
    let (width, height) = (raster.width(), raster.height());
    let mut encoded = CappedWriter(Vec::new());
    // Encode pixels anew without carrying any source metadata. Preserve alpha
    // for PNG; JPEG uses RGB and its own bounded compressed output.
    let mime = match format {
        ImageFormat::Png => {
            let pixels = raster.into_rgba8();
            PngEncoder::new(&mut encoded)
                .write_image(pixels.as_raw(), width, height, ExtendedColorType::Rgba8)
                .map_err(|_| RenditionError::Encode)?;
            "image/png"
        }
        ImageFormat::Jpeg => {
            let pixels = raster.into_rgb8();
            JpegEncoder::new_with_quality(&mut encoded, 85)
                .write_image(pixels.as_raw(), width, height, ExtendedColorType::Rgb8)
                .map_err(|_| RenditionError::Encode)?;
            "image/jpeg"
        }
        _ => unreachable!("format already validated"),
    };
    Ok(ImageRendition {
        mime,
        width,
        height,
        bytes: encoded.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let pixels = vec![40; width as usize * height as usize * 4];
        let mut bytes = Vec::new();
        PngEncoder::new(&mut bytes)
            .write_image(&pixels, width, height, ExtendedColorType::Rgba8)
            .unwrap();
        bytes
    }

    #[test]
    fn ordinary_png_preserves_alpha_and_resizes_without_changing_original() {
        let original = png(1600, 800);
        let saved = original.clone();
        let rendition = normalize_image(&original).unwrap();
        assert_eq!(original, saved);
        assert_eq!(
            (rendition.mime, rendition.width, rendition.height),
            ("image/png", 1024, 512)
        );
        let decoded = image::load_from_memory_with_format(&rendition.bytes, ImageFormat::Png)
            .unwrap()
            .into_rgba8();
        assert_eq!(decoded.get_pixel(0, 0).0, [40; 4]);
    }

    #[test]
    fn ordinary_jpeg_applies_orientation_and_drops_exif() {
        let pixels = vec![90; 32 * 16 * 3];
        let mut original = Vec::new();
        let mut encoder = JpegEncoder::new_with_quality(&mut original, 90);
        // Ordinary TIFF EXIF orientation 6 (rotate 90 degrees clockwise).
        encoder
            .set_exif_metadata(vec![
                0x49, 0x49, 0x2a, 0, 8, 0, 0, 0, 1, 0, 0x12, 1, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0,
                0, 0,
            ])
            .unwrap();
        encoder
            .write_image(&pixels, 32, 16, ExtendedColorType::Rgb8)
            .unwrap();
        let rendition = normalize_image(&original).unwrap();
        assert_eq!(
            (rendition.mime, rendition.width, rendition.height),
            ("image/jpeg", 16, 32)
        );
        let mut decoder =
            ImageReader::with_format(Cursor::new(&rendition.bytes), ImageFormat::Jpeg)
                .into_decoder()
                .unwrap();
        assert_eq!(decoder.dimensions(), (16, 32));
        assert!(decoder.exif_metadata().unwrap().is_none());
    }

    #[test]
    fn ordinary_input_limits_and_unsupported_formats_are_reported() {
        assert_eq!(
            normalize_image(b"a plain text document").err(),
            Some(RenditionError::UnsupportedFormat)
        );
        assert_eq!(normalize_image(&[]).err(), Some(RenditionError::InputLimit));
        assert_eq!(
            normalize_image(&vec![0; MAX_ORIGINAL_BYTES + 1]).err(),
            Some(RenditionError::InputLimit)
        );
        let too_wide = png(MAX_EDGE + 1, 1);
        assert_eq!(
            normalize_image(&too_wide).err(),
            Some(RenditionError::DimensionLimit)
        );
    }

    #[test]
    fn rendition_writer_enforces_the_output_budget() {
        let mut writer = CappedWriter(Vec::new());
        writer.write_all(&vec![1; MAX_RENDITION_BYTES]).unwrap();
        assert!(writer.write_all(&[1]).is_err());
        assert_eq!(writer.0.len(), MAX_RENDITION_BYTES);
    }
}
