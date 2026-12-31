//! Private in-process preparation for an explicitly submitted turn. File
//! references resolve descriptive metadata only; selected images resolve an
//! original and normalize it into short-lived request data. This type has no
//! transport, persistence, logging or provider execution entry point.
use crate::asset_store::AssetSummary;
use crate::db::Store;
use crate::image_rendition::{normalize_image, ImageRendition};
use crate::models::ModelRegistry;
use crate::provider::Provider;
use crate::provider_vision_wire::{
    project_request, AttachmentChoice, ImageKind, Rendition, WireFormat,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

const MAX_REFS: usize = 16;
const MAX_IMAGES: usize = 4;
const MAX_RAW_IMAGE: usize = 12 * 1024 * 1024;
const MAX_RAW_TOTAL: usize = 24 * 1024 * 1024;
const MAX_RENDITION_IMAGE: usize = 2 * 1024 * 1024;
const MAX_RENDITION_TOTAL: usize = 4 * 1024 * 1024;
const MAX_ENCODED_TOTAL: usize = 5 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

// Deliberately conservative: one image-bearing prepared turn at a time in
// this process, including its retained normalized bytes. File-only turns do
// not take the slot. This does not claim a decoder-wide hard memory bound.
static IMAGE_TURN_BUSY: AtomicBool = AtomicBool::new(false);
struct ImageTurnSlot;
impl ImageTurnSlot {
    fn acquire() -> Result<Self, String> {
        IMAGE_TURN_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| "image preparation is busy; retry explicitly".into())
    }
}
impl Drop for ImageTurnSlot {
    fn drop(&mut self) {
        IMAGE_TURN_BUSY.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AssetMode {
    #[default]
    FileOnly,
    Vision,
}
pub(crate) struct AssetSelection {
    pub(crate) id: String,
    pub(crate) mode: AssetMode,
}
struct PreparedAsset {
    summary: AssetSummary,
    image: Option<ImageRendition>,
}

// No Clone, Debug or Serialize: normalized bytes remain in memory for this
// turn and are only projected into a separate request envelope.
pub(crate) struct PreparedTurnAssets {
    assets: Vec<PreparedAsset>,
    format: Option<WireFormat>,
    owner: String,
    session: String,
    model: String,
    provider: Arc<dyn Provider>,
    text: String,
    _slot: Option<ImageTurnSlot>,
}

/// The actual already-selected model and enclosing ordinary turn identity.
/// Group these borrowed inputs so every preparation and reconciliation uses
/// the same explicit context, without changing its authorization contract.
#[derive(Clone, Copy)]
pub(crate) struct TurnAssetContext<'a> {
    pub(crate) store: &'a Store,
    pub(crate) owner: &'a str,
    pub(crate) session: &'a str,
    pub(crate) model: &'a str,
    pub(crate) registry: &'a ModelRegistry,
    pub(crate) provider: &'a Arc<dyn Provider>,
}

impl PreparedTurnAssets {
    pub(crate) fn prepare(
        context: &TurnAssetContext<'_>,
        text: &str,
        selected: &[AssetSelection],
    ) -> Result<Self, String> {
        let TurnAssetContext {
            store,
            owner,
            session,
            model,
            registry,
            provider,
        } = *context;
        let text = text.trim();
        if text.is_empty() || text.len() > 128 * 1024 {
            return Err("invalid turn text".into());
        }
        if selected.len() > MAX_REFS {
            return Err("too many asset references".into());
        }
        let images = selected
            .iter()
            .filter(|item| item.mode == AssetMode::Vision)
            .count();
        if images > MAX_IMAGES {
            return Err("too many selected images".into());
        }
        let format = if images == 0 {
            None
        } else {
            Some(
                registry
                    .selected_vision_format(model, owner, provider)
                    .ok_or("selected model does not support image input")?,
            )
        };
        let mut ids = HashSet::new();
        let mut total = 0usize;
        let mut summaries = Vec::with_capacity(selected.len());
        for item in selected {
            if !ids.insert(&item.id) {
                return Err("duplicate asset reference".into());
            }
            let summary = store
                .asset_summary(owner, session, &item.id)?
                .ok_or("asset unavailable")?;
            if item.mode == AssetMode::Vision {
                total = total
                    .checked_add(summary.byte_len)
                    .ok_or("image input limit exceeded")?;
                if summary.byte_len > MAX_RAW_IMAGE || total > MAX_RAW_TOTAL {
                    return Err("image input limit exceeded".into());
                }
            }
            summaries.push((item, summary));
        }
        let slot = if images == 0 {
            None
        } else {
            Some(ImageTurnSlot::acquire()?)
        };
        let mut assets = Vec::with_capacity(selected.len());
        let (mut raw, mut encoded) = (0usize, 0usize);
        for (item, summary) in summaries {
            let image = if item.mode == AssetMode::Vision {
                let original = store
                    .original_asset(owner, session, &summary.id)?
                    .ok_or("asset unavailable")?;
                if original.digest != summary.digest || original.bytes.len() != summary.byte_len {
                    return Err("asset changed".into());
                }
                let image = normalize_image(&original.bytes)
                    .map_err(|_| "could not normalize selected image")?;
                raw += image.bytes.len();
                encoded += image.bytes.len().div_ceil(3) * 4;
                if image.bytes.len() > MAX_RENDITION_IMAGE
                    || raw > MAX_RENDITION_TOTAL
                    || encoded > MAX_ENCODED_TOTAL
                {
                    return Err("normalized image budget exceeded".into());
                }
                Some(image)
            } else {
                None
            };
            assets.push(PreparedAsset { summary, image });
        }
        if format.is_some() && registry.selected_vision_format(model, owner, provider) != format {
            return Err("selected model changed; select images again".into());
        }
        Ok(Self {
            assets,
            format,
            owner: owner.to_owned(),
            session: session.to_owned(),
            model: model.to_owned(),
            provider: provider.clone(),
            text: text.to_owned(),
            _slot: slot,
        })
    }

    /// Only references and descriptive fields belong in a transcript. No raw
    /// image bytes, rendition, model payload or arbitrary file access.
    pub(crate) fn metadata(&self) -> Value {
        Value::Array(self.assets.iter().map(|asset| json!({
            "id":asset.summary.id, "label":asset.summary.label.as_str(), "digest":asset.summary.digest,
            "byteLen":asset.summary.byte_len,"mode":if asset.image.is_some() {"vision"} else {"file"}
        })).collect())
    }

    pub(crate) fn has_images(&self) -> bool {
        self.format.is_some()
    }

    pub(crate) fn encoded_image_bytes(&self) -> u64 {
        self.assets
            .iter()
            .filter_map(|asset| asset.image.as_ref())
            .map(|image| (image.bytes.len().div_ceil(3) * 4) as u64)
            .sum()
    }

    /// Check the exact accepted turn binding and retained reference before
    /// each ordinary request; the actual wire projection follows separately.
    pub(crate) fn validate_for_request(
        &self,
        context: &TurnAssetContext<'_>,
    ) -> Result<(), String> {
        let TurnAssetContext {
            store,
            owner,
            session,
            model,
            registry,
            provider,
        } = *context;
        if self.owner != owner
            || self.session != session
            || self.model != model
            || !Arc::ptr_eq(&self.provider, provider)
        {
            return Err("prepared turn selection changed".into());
        }
        if let Some(format) = self.format {
            if registry.selected_vision_format(model, owner, provider) != Some(format) {
                return Err("selected model changed; select images again".into());
            }
        }
        for asset in &self.assets {
            let current = store
                .asset_summary(owner, session, &asset.summary.id)?
                .ok_or("asset unavailable")?;
            if current.digest != asset.summary.digest || current.byte_len != asset.summary.byte_len
            {
                return Err("asset changed".into());
            }
        }
        Ok(())
    }

    /// Native adapter-only projection into its final ordinary request body.
    pub(crate) fn project_native(
        &self,
        format: WireFormat,
        envelope: Value,
        current: usize,
    ) -> Result<Value, String> {
        if self.format != Some(format) {
            return Err("selected image wire format changed".into());
        }
        let content = envelope
            .get("messages")
            .and_then(Value::as_array)
            .and_then(|messages| messages.get(current))
            .filter(|message| message["role"] == "user")
            .map(|message| &message["content"])
            .ok_or("current turn message unavailable")?;
        if content.as_str() != Some(self.text.as_str())
            && *content != json!([{"type":"text","text":self.text}])
        {
            return Err("current turn message changed".into());
        }
        let choices = self
            .assets
            .iter()
            .map(|asset| match &asset.image {
                None => AttachmentChoice::FileOnly,
                Some(image) => AttachmentChoice::Vision(Rendition {
                    kind: if image.mime == "image/png" {
                        ImageKind::Png
                    } else {
                        ImageKind::Jpeg
                    },
                    width: image.width,
                    height: image.height,
                    bytes: &image.bytes,
                }),
            })
            .collect::<Vec<_>>();
        project_request(
            format,
            true,
            envelope,
            current,
            &self.text,
            &choices,
            MAX_REQUEST_BYTES,
        )
        .map_err(|_| "selected image request budget exceeded".into())
    }

    #[cfg(test)]
    fn request(
        &self,
        context: &TurnAssetContext<'_>,
        envelope: Value,
        current: usize,
    ) -> Result<Value, String> {
        self.validate_for_request(context)?;
        match self.format {
            Some(format) => self.project_native(format, envelope, current),
            None => Ok(envelope),
        }
    }
}

#[cfg(test)]
#[path = "prepared_turn_assets_tests.rs"]
mod tests;
