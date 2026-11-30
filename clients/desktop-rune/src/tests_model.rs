//! Profiles, URL validation and session-row ordering.

use crate::{ServerProfile, SessionSummary, build_rows, load_profiles, save_profiles};

#[test]
fn profile_url_and_name_validation() {
    for url in [
        "http://localhost:8787",
        "https://hans.example",
        "http://[::1]:8787/",
        "https://host.example/path",
    ] {
        assert!(
            ServerProfile::new("home", url, "admin").is_valid(),
            "rejected {url}"
        );
    }
    for url in [
        "ftp://host",
        "host:8787",
        "http://",
        "http://user:secret@host",
        "http://bad host",
        "/relative",
    ] {
        assert!(
            !ServerProfile::new("home", url, "admin").is_valid(),
            "accepted {url}"
        );
    }
    assert!(!ServerProfile::new("", "https://host", "admin").is_valid());
    assert!(!ServerProfile::new("home", "https://host", "").is_valid());
}

#[test]
fn profile_serialization_round_trip_stores_no_password() {
    let profile = ServerProfile {
        name: "lab".into(),
        url: "https://lab.example:9443".into(),
        username: "ada".into(),
        last_used: 1234,
    };
    let json = serde_json::to_string(&profile).unwrap();
    assert!(!json.to_ascii_lowercase().contains("password"), "{json}");
    assert_eq!(
        serde_json::from_str::<ServerProfile>(&json).unwrap(),
        profile
    );

    let stored = serde_json::from_str::<Vec<ServerProfile>>(
        r#"[{"name":"x","url":"http://u:secret@host","username":"ada","last_used":1}]"#,
    )
    .unwrap();
    assert!(!stored[0].is_valid());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn desktop_profile_json_round_trip_at_supplied_path() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("hans-rune-{nanos}.json"));
    let profiles = vec![ServerProfile::new("home", "https://host.example", "ada")];
    save_profiles(&path, &profiles).unwrap();
    assert_eq!(load_profiles(&path), profiles);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn build_rows_indents_children_and_orders_roots() {
    let rows = build_rows(&[
        SessionSummary {
            id: "old".into(),
            title: "old".into(),
            agent: String::new(),
            parent_id: None,
            updated_at: 1,
        },
        SessionSummary {
            id: "new".into(),
            title: "new".into(),
            agent: String::new(),
            parent_id: None,
            updated_at: 2,
        },
        SessionSummary {
            id: "kid".into(),
            title: "kid".into(),
            agent: String::new(),
            parent_id: Some("new".into()),
            updated_at: 3,
        },
    ]);
    let ids: Vec<(&str, usize)> = rows
        .iter()
        .map(|row| (row.id.as_str(), row.depth))
        .collect();
    assert_eq!(ids, vec![("new", 0), ("kid", 1), ("old", 0)]);
}
