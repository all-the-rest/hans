//! Owner-only sign-in handoff (#153, design in #66).
//!
//! The owner submits credentials through a private form; the server drives a
//! fixed sequence of already-whitelisted input actions into the visible
//! browser and keeps the values in memory only. Nothing here is a chat
//! message, tool argument, event, audit payload or database row: the caller
//! audits only an outcome token.

use serde_json::{json, Value};

pub const MAX_FIELD_BYTES: usize = 512;
pub const MAX_SIGNIN_BODY_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigninRequest {
    pub username: Option<String>,
    pub password: String,
    pub submit: bool,
}

fn field<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str, String> {
    let value = object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} must be a string"))?;
    if value.is_empty() || value.len() > MAX_FIELD_BYTES {
        return Err(format!("{key} must be 1..={MAX_FIELD_BYTES} bytes"));
    }
    Ok(value)
}

/// Strict body parser shared by the HTTP route and its tests. Credential
/// values are never echoed in an error message.
pub fn parse(value: &Value) -> Result<SigninRequest, String> {
    let Some(object) = value.as_object() else {
        return Err("body must be a JSON object".to_string());
    };
    if let Some(key) = object.keys().find(|key| {
        !matches!(
            key.as_str(),
            "attachmentID" | "tabID" | "username" | "password" | "submit"
        )
    }) {
        return Err(format!("unknown field: {key}"));
    }
    let password = field(object, "password")?.to_string();
    let username = match object.get("username") {
        None | Some(Value::Null) => None,
        Some(_) => Some(field(object, "username")?.to_string()),
    };
    let submit = match object.get("submit") {
        None => true,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "submit must be a boolean".to_string())?,
    };
    Ok(SigninRequest {
        username,
        password,
        submit,
    })
}

/// Fixed drive sequence: optional username + Tab, password, optional Enter.
/// Any action error stops the sequence; a partial handoff is reported as a
/// failure, never retried silently.
pub fn run<F>(request: &SigninRequest, mut drive: F) -> Result<(), String>
where
    F: FnMut(&str, &Value) -> Result<(), String>,
{
    if let Some(username) = &request.username {
        drive("fill", &json!({"value": username}))?;
        drive("press", &json!({"key": "Tab"}))?;
    }
    drive("fill", &json!({"value": request.password}))?;
    if request.submit {
        drive("press", &json!({"key": "Enter"}))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(request: &SigninRequest) -> Vec<(String, Value)> {
        let mut actions = Vec::new();
        run(request, |action, args| {
            actions.push((action.to_string(), args.clone()));
            Ok(())
        })
        .unwrap();
        actions
    }

    #[test]
    fn strict_body_never_echoes_values() {
        assert_eq!(
            parse(&json!({"password": "pw"})).unwrap(),
            SigninRequest {
                username: None,
                password: "pw".to_string(),
                submit: true
            }
        );
        assert!(parse(&json!({"password": ""})).is_err());
        assert!(parse(&json!({"password": "x".repeat(MAX_FIELD_BYTES + 1)})).is_err());
        assert!(parse(&json!({"password": "pw", "username": 1})).is_err());
        assert!(parse(&json!({"password": "pw", "submit": "yes"})).is_err());
        let error = parse(&json!({"password": "pw", "url": "https://x"})).unwrap_err();
        assert!(!error.contains("pw"), "errors never echo a credential");
    }

    #[test]
    fn drive_sequence_is_fixed() {
        let with_user = SigninRequest {
            username: Some("alice".to_string()),
            password: "secret".to_string(),
            submit: true,
        };
        let actions = record(&with_user);
        assert_eq!(actions.len(), 4);
        assert_eq!(actions[0].0, "fill");
        assert_eq!(actions[0].1["value"], "alice");
        assert_eq!(actions[1], ("press".to_string(), json!({"key": "Tab"})));
        assert_eq!(actions[2].1["value"], "secret");
        assert_eq!(actions[3], ("press".to_string(), json!({"key": "Enter"})));

        let password_only = SigninRequest {
            username: None,
            password: "secret".to_string(),
            submit: false,
        };
        let actions = record(&password_only);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].0, "fill");
    }

    #[test]
    fn drive_stops_on_the_first_error() {
        let request = SigninRequest {
            username: Some("alice".to_string()),
            password: "secret".to_string(),
            submit: true,
        };
        let mut seen = 0;
        let result = run(&request, |_, _| {
            seen += 1;
            if seen == 2 {
                Err("boom".to_string())
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err("boom".to_string()));
        assert_eq!(seen, 2, "no later action runs after a failure");
    }
}
