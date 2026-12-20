//! Loading psychoscript plugin sources: the manifest header, entry
//! validation, the compile cache, and the embedded/operator catalogues.
//! `psycho_plugin.rs` re-exports [`load_all`].

use super::PluginLimits;
use crate::plugins::{Capability, PluginManifest, SessionPlugin};
use psychoscript::{Compiled, Runtime};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// A plugin source compiled into the binary.
pub struct EmbeddedSource {
    pub name: &'static str,
    pub source: &'static str,
}

pub(super) const EMBEDDED: &[EmbeddedSource] = &[
    // The goal mechanism is a shipped plugin, enabled by default (#144).
    EmbeddedSource {
        name: "goal",
        source: include_str!("../plugins/goal.ps"),
    },
    EmbeddedSource {
        name: "example",
        source: include_str!("../plugins/example.ps"),
    },
];

pub(super) fn is_embedded(name: &str) -> bool {
    EMBEDDED.iter().any(|embedded| embedded.name == name)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RawManifest {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) api_version: String,
    #[serde(default)]
    pub(super) description: String,
    #[serde(default)]
    pub(super) capabilities: Vec<String>,
    pub(super) entries: Vec<String>,
    #[serde(default)]
    pub(super) enabled_by_default: bool,
}

pub(super) fn header(source: &str) -> Result<RawManifest, String> {
    let mut found: Option<RawManifest> = None;
    for line in source.lines() {
        let Some(rest) = line.trim_start().strip_prefix(super::HEADER_PREFIX) else {
            continue;
        };
        if found.is_some() {
            return Err("multiple hans-plugin manifest headers".to_string());
        }
        found = Some(
            serde_json::from_str(rest.trim())
                .map_err(|error| format!("invalid hans-plugin manifest: {error}"))?,
        );
    }
    found.ok_or_else(|| format!("missing '{} {{...}}' manifest header", super::HEADER_PREFIX))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Entry {
    Command,
    PromptSection,
    AfterTurn,
    Rpc,
    PinsSession,
}

impl Entry {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::PromptSection => "promptSection",
            Self::AfterTurn => "afterTurn",
            Self::Rpc => "rpc",
            Self::PinsSession => "pinsSession",
        }
    }

    fn capability(self) -> Capability {
        match self {
            Self::Command => Capability::Commands,
            Self::PromptSection => Capability::PromptSection,
            Self::AfterTurn => Capability::TurnHook,
            Self::Rpc => Capability::Rpc,
            Self::PinsSession => Capability::SessionState,
        }
    }

    fn named(name: &str) -> Option<Self> {
        [
            Self::Command,
            Self::PromptSection,
            Self::AfterTurn,
            Self::Rpc,
            Self::PinsSession,
        ]
        .into_iter()
        .find(|entry| entry.name() == name)
    }
}

pub(super) fn manifest_of(raw: &RawManifest) -> Result<PluginManifest, String> {
    let mut capabilities = Vec::new();
    for name in &raw.capabilities {
        let capability =
            Capability::named(name).ok_or_else(|| format!("unknown plugin capability '{name}'"))?;
        capabilities.push(capability);
    }
    let manifest = PluginManifest {
        name: raw.name.clone(),
        version: raw.version.clone(),
        api_version: raw.api_version.clone(),
        description: raw.description.clone(),
        capabilities,
        enabled_by_default: raw.enabled_by_default,
    };
    crate::plugins::validate_manifest(&manifest)?;
    Ok(manifest)
}

pub(super) fn entries_of(
    raw: &[String],
    capabilities: &[Capability],
) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for name in raw {
        let entry = Entry::named(name).ok_or_else(|| format!("unknown plugin entry '{name}'"))?;
        if entries.contains(&entry) {
            return Err(format!("plugin entry '{name}' is declared twice"));
        }
        if !capabilities.contains(&entry.capability()) {
            return Err(format!(
                "plugin entry '{name}' requires the '{}' capability",
                entry.capability().as_str()
            ));
        }
        entries.push(entry);
    }
    for entry in [
        Entry::Command,
        Entry::PromptSection,
        Entry::AfterTurn,
        Entry::Rpc,
    ] {
        if capabilities.contains(&entry.capability()) && !entries.contains(&entry) {
            return Err(format!(
                "plugin capability '{}' requires the '{}' entry",
                entry.capability().as_str(),
                entry.name()
            ));
        }
    }
    if capabilities.contains(&Capability::SessionView) && !capabilities.contains(&Capability::Rpc) {
        return Err("plugin capability 'sessionView' requires the 'rpc' capability".to_string());
    }
    Ok(entries)
}

pub(super) fn compile(source: &str) -> Result<Compiled, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Compiled>>> = OnceLock::new();
    let program = format!("{source}\n{}", super::DISPATCHER);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(compiled) = cache.get(&program) {
        return Ok(compiled.clone());
    }
    let compiled = Runtime::make().compile(&program).map_err(|diagnostic| {
        let mut message = format!("{}: {}", diagnostic.kind, diagnostic.message_lossy());
        if let Some((line, column)) = diagnostic.location {
            message.push_str(&format!(" (line {line}:{column})"));
        }
        message
    })?;
    cache.insert(program, compiled.clone());
    Ok(compiled)
}

fn directory_sources(directory: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "cannot read plugin directory {}: {error}",
                directory.display()
            ))
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "ps") && path.is_file())
        .collect();
    paths.sort();
    let mut sources = Vec::with_capacity(paths.len());
    for path in paths {
        let source = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read plugin {}: {error}", path.display()))?;
        sources.push((path, source));
    }
    Ok(sources)
}

/// Load the embedded plugins first, then every `*.ps` in the operator
/// directory in name order. A directory file that is byte-identical to an
/// embedded source is skipped: with `HANS_DB=./x.db` the operator directory is
/// the repository's own `plugins/`, and the same plugin must not load twice. A
/// duplicate name with a different source or an invalid plugin is a
/// configuration error.
pub fn load_all(
    directory: Option<&Path>,
    limits: PluginLimits,
) -> Result<Vec<Arc<dyn SessionPlugin>>, String> {
    load_all_with(directory, limits, &|_| true)
}

/// [`load_all`] but only enabled plugins are compiled and probed. A disabled
/// plugin keeps its parsed manifest and entries (the caller may still list its
/// command) without ever running its top-level code. The retention scan uses
/// this: disabled state pins conservatively and its program must stay inert.
pub fn load_all_with(
    directory: Option<&Path>,
    limits: PluginLimits,
    enabled: &dyn Fn(&PluginManifest) -> bool,
) -> Result<Vec<Arc<dyn SessionPlugin>>, String> {
    let mut plugins = Vec::new();
    for embedded in EMBEDDED {
        let plugin = super::load_one_with(
            embedded.source,
            &format!("embedded:{}", embedded.name),
            limits,
            enabled,
        )?;
        if plugin.manifest.name != embedded.name {
            return Err(format!(
                "embedded plugin {} declares name '{}'",
                embedded.name, plugin.manifest.name
            ));
        }
        plugins.push(plugin);
    }
    if let Some(directory) = directory {
        for (path, source) in directory_sources(directory)? {
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("");
            if EMBEDDED
                .iter()
                .any(|embedded| embedded.name == stem && embedded.source == source)
            {
                continue;
            }
            let plugin =
                super::load_one_with(&source, &path.display().to_string(), limits, enabled)?;
            if plugin.manifest.name != stem {
                return Err(format!(
                    "plugin file {} must declare name '{stem}'",
                    path.display()
                ));
            }
            plugins.push(plugin);
        }
    }
    let mut names = HashSet::new();
    for plugin in &plugins {
        if !names.insert(plugin.manifest.name.clone()) {
            return Err(format!("plugin '{}' is loaded twice", plugin.manifest.name));
        }
    }
    Ok(plugins
        .into_iter()
        .map(|plugin| plugin as Arc<dyn SessionPlugin>)
        .collect())
}
