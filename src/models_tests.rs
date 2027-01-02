use super::*;
use serde_json::json;

fn root_with(value: Value) -> Config {
    let mut base = json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$16384$abc$def"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"}
    });
    base.as_object_mut()
        .unwrap()
        .extend(value.as_object().unwrap().clone());
    crate::config::validate_config(&base, "test").unwrap()
}

#[test]
fn legacy_provider_synthesizes_main_default() {
    let config = root_with(json!({
        "provider": {"type": "fake", "model": "m1", "script": [{"content": "hi"}]}
    }));
    let registry = ModelRegistry::from_config(&config).unwrap();
    let catalogue = registry.catalogue();
    assert_eq!(catalogue["default"], "m1");
    assert_eq!(catalogue["data"][0]["providerId"], "main");
    assert_eq!(catalogue["data"][0]["providerName"], "fake");
    assert_eq!(catalogue["data"][0]["configured"], true);
    assert_eq!(registry.default_id(), "m1");
    assert!(registry.resolve(None).is_some());
    assert!(registry.resolve(Some("nope")).is_none());
    let status = registry.provider_status();
    assert_eq!(status["data"][0]["kind"], "fake");
    assert_eq!(status["data"][0]["hasApiKey"], false);
}

#[test]
fn models_mode_catalogue_and_default_rules() {
    let config = root_with(json!({
        "providers": {
            "fast": {"type": "fake", "model": "fast-1"},
            "smart": {"type": "openai", "baseUrl": "https://api.example.test", "apiKey": "sk-test"},
            "decision": {"type": "fake", "model": "dec-1"}
        },
        "models": [
            {"id": "fast", "provider": "fast", "contextLimit": 32000},
            {"id": "smart", "provider": "smart", "model": "gpt-x", "default": true}
        ]
    }));
    let registry = ModelRegistry::from_config(&config).unwrap();
    let catalogue = registry.catalogue();
    assert_eq!(catalogue["default"], "smart");
    assert_eq!(catalogue["data"].as_array().unwrap().len(), 2);
    assert_eq!(catalogue["data"][0]["contextLimit"], 32000);
    assert_eq!(
        registry.catalogue_for_user("alice")["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(registry.has_api_key("smart"));
    assert_eq!(catalogue["data"][1]["configured"], true);
    registry.clear_key("smart");
    assert_eq!(
        registry.catalogue_for_user("alice")["data"][1]["configured"],
        false
    );
    assert!(registry.decision_provider().is_some());
    registry.replace_key("fast", "new-key".to_string()).unwrap();
    assert!(registry.has_api_key("fast"));
    registry.clear_key("fast");
    assert!(!registry.has_api_key("fast"));
    // Sanitized: no key or baseUrl anywhere.
    let text = catalogue.to_string() + &registry.provider_status().to_string();
    assert!(!text.contains("sk-test"));
    assert!(!text.contains("api.example.test"));
}

#[test]
fn modality_declaration_tracks_the_exact_selected_model_without_advertising_it() {
    let input = json!({
        "providers": {"p": {"type":"openai","baseUrl":"https://example.test","apiKey":"fixture","model":"text"}},
        "models": [
            {"id":"plain","provider":"p"},
            {"id":"vision","provider":"p","model":"image","inputModalities":["text","image"]}
        ]
    });
    let config = root_with(input.clone());
    let registry = ModelRegistry::from_config(&config).unwrap();
    let (_, plain) = registry.resolve_for_user(Some("plain"), "admin").unwrap();
    let (_, vision) = registry.resolve_for_user(Some("vision"), "admin").unwrap();
    assert!(registry
        .selected_vision_format("plain", "admin", &plain)
        .is_none());
    assert!(matches!(
        registry.selected_vision_format("vision", "admin", &vision),
        Some(crate::provider_vision_wire::WireFormat::OpenAi)
    ));
    assert!(!registry.catalogue().to_string().contains("inputModalities"));
    let mut changed = input;
    changed["models"][1]["inputModalities"] = json!(["text"]);
    registry.apply_config(&root_with(changed)).unwrap();
    assert!(registry
        .selected_vision_format("vision", "admin", &vision)
        .is_none());
    let (_, new_vision) = registry.resolve_for_user(Some("vision"), "admin").unwrap();
    assert!(registry
        .selected_vision_format("vision", "admin", &new_vision)
        .is_none());
}

#[test]
fn validation_errors() {
    // provider + models conflict, via validate_config.
    let mut value = json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$1$a$b"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"},
        "provider": {"type": "none"},
        "providers": {"p": {"type": "none"}},
        "models": [{"id": "m", "provider": "p"}]
    });
    let error = crate::config::validate_config(&value, "test").unwrap_err();
    assert!(error.contains("must not both"), "{error}");

    // Duplicate model ids.
    value.as_object_mut().unwrap().remove("provider");
    value["models"] = json!([
        {"id": "m", "provider": "p"},
        {"id": "m", "provider": "p"}
    ]);
    assert!(crate::config::validate_config(&value, "test").is_err());

    // provider + providers (without models) is also rejected.
    let mut legacy_and_providers = json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$1$a$b"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"},
        "provider": {"type": "none"},
        "providers": {"p": {"type": "fake"}}
    });
    let error = crate::config::validate_config(&legacy_and_providers, "test").unwrap_err();
    assert!(error.contains("must not both"), "{error}");

    // A providers map with only `decision` has no catalogue model.
    legacy_and_providers
        .as_object_mut()
        .unwrap()
        .remove("provider");
    legacy_and_providers["providers"] = json!({"decision": {"type": "fake"}});
    let error = crate::config::validate_config(&legacy_and_providers, "test").unwrap_err();
    assert!(error.contains("at least one catalogue model"), "{error}");

    // Two defaults.
    value["models"] = json!([
        {"id": "a", "provider": "p", "default": true},
        {"id": "b", "provider": "p", "default": true}
    ]);
    assert!(crate::config::validate_config(&value, "test").is_err());

    // Bad model id and unknown provider.
    value["models"] = json!([{"id": "bad id", "provider": "p"}]);
    assert!(crate::config::validate_config(&value, "test").is_err());
    value["models"] = json!([{"id": "ok", "provider": "ghost"}]);
    assert!(crate::config::validate_config(&value, "test").is_err());

    // Remote provider without model anywhere fails; legacy messages retained.
    let mut value = json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$1$a$b"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"},
        "provider": {"type": "openai", "baseUrl": "https://x.test", "apiKey": "k"}
    });
    let error = crate::config::validate_config(&value, "test").unwrap_err();
    assert_eq!(error, "provider.model is required");
    // Inline provider entry.
    value.as_object_mut().unwrap().remove("provider");
    value["models"] = json!([
        {"id": "inl", "provider": {"type": "fake"}}
    ]);
    let config = crate::config::validate_config(&value, "test").unwrap();
    let registry = ModelRegistry::from_config(&config).unwrap();
    assert_eq!(registry.catalogue()["data"][0]["providerId"], "inline-inl");
}

#[test]
fn allowed_users_filters_catalogue_and_resolution() {
    let config = root_with(json!({
        "providers": {
            "shared": {"type": "fake", "model": "shared-1"},
            "private": {"type": "fake", "model": "priv-1", "allowedUsers": ["alice"]}
        },
        "models": [
            {"id": "shared", "provider": "shared"},
            {"id": "private", "provider": "private", "default": true}
        ]
    }));
    let registry = ModelRegistry::from_config(&config).unwrap();
    // Without a user context restricted entries stay invisible (fail closed).
    assert_eq!(registry.catalogue()["data"].as_array().unwrap().len(), 1);
    assert_eq!(registry.catalogue()["data"][0]["id"], "shared");
    let alice = registry.catalogue_for_user("alice");
    assert_eq!(alice["default"], "private");
    assert_eq!(alice["data"].as_array().unwrap().len(), 2);
    let bob = registry.catalogue_for_user("bob");
    assert_eq!(bob["default"], "shared");
    assert_eq!(bob["data"].as_array().unwrap().len(), 1);
    assert_eq!(bob["data"][0]["id"], "shared");
    assert_eq!(bob["data"][0]["default"], true);
    assert!(registry
        .resolve_for_user(Some("private"), "alice")
        .is_some());
    assert!(registry.resolve_for_user(Some("private"), "bob").is_none());
    assert_eq!(
        registry
            .resolve_for_user(None, "bob")
            .map(|(id, _)| id)
            .as_deref(),
        Some("shared")
    );
    assert_eq!(registry.default_id_for_user("bob"), "shared");
    // Without a user context restricted entries are invisible (fail closed).
    assert!(registry.resolve(Some("private")).is_none());
    assert_eq!(
        registry.resolve(None).map(|(id, _)| id).as_deref(),
        Some("shared")
    );
}
