//! Transient request projection; never persisted or used for compaction.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};

const MAX_IMAGES: usize = 4;
const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENCODED_IMAGE_BYTES: usize = 5 * 1024 * 1024;
const MAX_DIMENSION: u32 = 2048;
const MAX_TOTAL_PIXELS: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireFormat {
    OpenAi,
    Anthropic,
}

#[derive(Clone, Copy)]
pub(crate) enum ImageKind {
    Png,
    Jpeg,
}

impl ImageKind {
    fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }
}

// Deliberately neither Debug nor Serialize: this is transient borrowed data,
// not an attachment reference, persisted message, or public request type.
pub(crate) struct Rendition<'a> {
    pub(crate) kind: ImageKind,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) bytes: &'a [u8],
}

pub(crate) enum AttachmentChoice<'a> {
    // File-only has no rendition bytes to accidentally encode.
    FileOnly,
    Vision(Rendition<'a>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WireError {
    UnsupportedModality,
    ImageCount,
    ImageBytes,
    TotalBytes,
    EncodedImageBytes,
    RequestBytes,
    InvalidEnvelope,
    ImageDimensions,
    TotalPixels,
}

/// Produce the content field of one explicitly selected user message.
/// A future integration must invoke this only for an authorized, pinned
/// model on the chosen turn, after validation/normalization and never for
/// an ordinary history/compaction projection. Validate all budgets before
/// any base64 allocation; no selected images preserves the text-only shape.
fn user_content(
    format: WireFormat,
    image_allowed: bool,
    text: &str,
    choices: &[AttachmentChoice<'_>],
) -> Result<Value, WireError> {
    build_content(format, image_allowed, text, choices, true)
}

fn build_content(
    format: WireFormat,
    image_allowed: bool,
    text: &str,
    choices: &[AttachmentChoice<'_>],
    encode: bool,
) -> Result<Value, WireError> {
    let images = choices.iter().filter_map(|choice| match choice {
        AttachmentChoice::FileOnly => None,
        AttachmentChoice::Vision(image) => Some(image),
    });
    let count = images.clone().count();
    if count == 0 {
        return Ok(match format {
            WireFormat::OpenAi => json!(text),
            WireFormat::Anthropic if text.is_empty() => json!([]),
            WireFormat::Anthropic => json!([{"type":"text","text":text}]),
        });
    }
    if !image_allowed {
        return Err(WireError::UnsupportedModality);
    }
    if count > MAX_IMAGES {
        return Err(WireError::ImageCount);
    }
    let (mut bytes, mut pixels) = (0, 0);
    for image in images.clone() {
        if image.bytes.is_empty() || image.bytes.len() > MAX_IMAGE_BYTES {
            return Err(WireError::ImageBytes);
        }
        if image.width == 0
            || image.height == 0
            || image.width > MAX_DIMENSION
            || image.height > MAX_DIMENSION
        {
            return Err(WireError::ImageDimensions);
        }
        bytes += image.bytes.len();
        pixels += u64::from(image.width) * u64::from(image.height);
        if bytes > MAX_TOTAL_BYTES {
            return Err(WireError::TotalBytes);
        }
        if pixels > MAX_TOTAL_PIXELS {
            return Err(WireError::TotalPixels);
        }
    }
    if encoded_image_bytes(choices) > MAX_ENCODED_IMAGE_BYTES {
        return Err(WireError::EncodedImageBytes);
    }
    let mut blocks = Vec::with_capacity(count + 1);
    if !text.is_empty() {
        blocks.push(json!({"type":"text","text":text}));
    }
    for image in images {
        let data = if encode {
            STANDARD.encode(image.bytes)
        } else {
            String::new()
        };
        let mime = image.kind.mime();
        blocks.push(match format {
            WireFormat::OpenAi => json!({
                "type":"image_url", "image_url":{"url":format!("data:{mime};base64,{data}")}
            }),
            WireFormat::Anthropic => json!({
                "type":"image", "source":{"type":"base64","media_type":mime,"data":data}
            }),
        });
    }
    Ok(Value::Array(blocks))
}

// The per-image raw limits above make this arithmetic bounded. Each payload
// is base64-padded independently, not after concatenating the raw images.
fn encoded_image_bytes(choices: &[AttachmentChoice<'_>]) -> usize {
    choices
        .iter()
        .filter_map(|choice| match choice {
            AttachmentChoice::FileOnly => None,
            AttachmentChoice::Vision(image) => Some(image.bytes.len().div_ceil(3) * 4),
        })
        .sum()
}

/// Experiment: project only the designated current user message in a
/// synthetic, already-built request. A placeholder content of the exact
/// shape lets us check the *entire* serialized envelope including JSON
/// escaping, tools and prior messages before allocating encoded images.
/// The caller-supplied budget is experimental, not a provider limit.
pub(crate) fn project_request(
    format: WireFormat,
    image_allowed: bool,
    mut envelope: Value,
    current: usize,
    text: &str,
    choices: &[AttachmentChoice<'_>],
    max_request_bytes: usize,
) -> Result<Value, WireError> {
    let placeholder = build_content(format, image_allowed, text, choices, false)?;
    let user = envelope
        .get_mut("messages")
        .and_then(Value::as_array_mut)
        .and_then(|messages| messages.get_mut(current))
        .filter(|message| message.get("role").and_then(Value::as_str) == Some("user"))
        .ok_or(WireError::InvalidEnvelope)?;
    user["content"] = placeholder;
    let size = serde_json::to_vec(&envelope)
        .map_err(|_| WireError::InvalidEnvelope)?
        .len();
    // Base64 alphabet needs no JSON escaping. Prefixes and delimiters were
    // already included in the placeholder serialization.
    let projected_size = size
        .checked_add(encoded_image_bytes(choices))
        .ok_or(WireError::RequestBytes)?;
    if projected_size > max_request_bytes {
        return Err(WireError::RequestBytes);
    }
    envelope["messages"][current]["content"] = user_content(format, image_allowed, text, choices)?;
    // Defensive exact check in case the shape or escaping rules ever change.
    if serde_json::to_vec(&envelope)
        .map_err(|_| WireError::InvalidEnvelope)?
        .len()
        != projected_size
    {
        return Err(WireError::InvalidEnvelope);
    }
    Ok(envelope)
}

#[cfg(test)]
#[path = "provider_vision_wire_tests.rs"]
mod tests;
