//! Strict remote input actions for the visible browser surface (#92).
//!
//! The client chooses one of seven verbs and small typed arguments. No
//! `evaluate`, raw CDP method, URL or arbitrary script can be requested: this
//! module maps verbs to fixed, server-authored CDP commands routed through
//! the #91 engine in the #90 profile. Argument and result text never reaches
//! events, audit rows or the database.

use super::engine::Tab;
use serde_json::{json, Value};

pub const ACTION_WHITELIST: &[&str] = &[
    "click", "hover", "fill", "scroll", "press", "select", "focus",
];
pub const MAX_ACTION_ARGS_BYTES: usize = 4096;
pub const MAX_ACTION_STRING_BYTES: usize = 2048;

#[derive(Clone, Debug, PartialEq)]
pub enum BrowserAction {
    Click { x: f64, y: f64, button: String },
    Hover { x: f64, y: f64 },
    Fill { value: String },
    Scroll { delta_x: f64, delta_y: f64 },
    Press { key: String },
    Select { value: String },
    Focus,
}

impl BrowserAction {
    pub fn name(&self) -> &'static str {
        match self {
            BrowserAction::Click { .. } => "click",
            BrowserAction::Hover { .. } => "hover",
            BrowserAction::Fill { .. } => "fill",
            BrowserAction::Scroll { .. } => "scroll",
            BrowserAction::Press { .. } => "press",
            BrowserAction::Select { .. } => "select",
            BrowserAction::Focus => "focus",
        }
    }

    /// Fixed CDP commands. Only the tab's server-side target id and typed
    /// arguments are interpolated; the client never supplies a method name.
    pub fn to_cdp(&self, tab: &Tab) -> Vec<(String, Value)> {
        match self {
            BrowserAction::Click { x, y, button } => vec![
                (
                    "Input.dispatchMouseEvent".to_string(),
                    json!({"type": "mousePressed", "x": x, "y": y, "button": button, "clickCount": 1}),
                ),
                (
                    "Input.dispatchMouseEvent".to_string(),
                    json!({"type": "mouseReleased", "x": x, "y": y, "button": button, "clickCount": 1}),
                ),
            ],
            BrowserAction::Hover { x, y } => vec![(
                "Input.dispatchMouseEvent".to_string(),
                json!({"type": "mouseMoved", "x": x, "y": y, "button": "none"}),
            )],
            BrowserAction::Fill { value } => {
                vec![("Input.insertText".to_string(), json!({"text": value}))]
            }
            BrowserAction::Scroll { delta_x, delta_y } => vec![(
                "Input.dispatchMouseEvent".to_string(),
                json!({"type": "mouseWheel", "x": 0, "y": 0, "deltaX": delta_x, "deltaY": delta_y}),
            )],
            BrowserAction::Press { key } => vec![
                (
                    "Input.dispatchKeyEvent".to_string(),
                    json!({"type": "keyDown", "key": key, "code": "", "text": key}),
                ),
                (
                    "Input.dispatchKeyEvent".to_string(),
                    json!({"type": "keyUp", "key": key, "code": ""}),
                ),
            ],
            BrowserAction::Select { value } => {
                // Server-authored fixed template: the client supplies a value,
                // never an expression or a script.
                let expression = format!(
                    "(() => {{ const el = document.activeElement; if (!el || !('value' in el)) return false; el.value = {}; el.dispatchEvent(new Event('change', {{bubbles: true}})); return true; }})()",
                    json!(value)
                );
                vec![(
                    "Runtime.evaluate".to_string(),
                    json!({"expression": expression, "returnByValue": true, "userGesture": true}),
                )]
            }
            BrowserAction::Focus => vec![
                (
                    "Target.activateTarget".to_string(),
                    json!({"targetId": tab.target_id}),
                ),
                ("Page.bringToFront".to_string(), json!({})),
            ],
        }
    }
}

fn forbidden_key(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.keys().any(|key| {
            matches!(
                key.as_str(),
                "url" | "evaluate" | "expression" | "script" | "cdp" | "method" | "params"
            ) || forbidden_key(&object[key])
        }),
        Value::Array(items) => items.iter().any(forbidden_key),
        _ => false,
    }
}

fn number(value: Option<&Value>, key: &str) -> Result<f64, String> {
    let Some(value) = value else {
        return Err(format!("{key} is required"));
    };
    let Some(number) = value.as_f64() else {
        return Err(format!("{key} must be a number"));
    };
    if !number.is_finite() || number.abs() > 10_000.0 {
        return Err(format!("{key} is out of range"));
    }
    Ok(number)
}

fn text(value: Option<&Value>, key: &str) -> Result<String, String> {
    let Some(value) = value.and_then(Value::as_str) else {
        return Err(format!("{key} must be a string"));
    };
    if value.len() > MAX_ACTION_STRING_BYTES || value.chars().any(char::is_control) {
        return Err(format!("{key} is too long or contains control characters"));
    }
    Ok(value.to_string())
}

/// Strict parser: unknown action names, unknown/forbidden argument keys and
/// oversized payloads are all hard errors before any engine call is made.
pub fn parse_action(action: &str, args: &Value) -> Result<BrowserAction, String> {
    if !ACTION_WHITELIST.contains(&action) {
        return Err("unknown browser action".to_string());
    }
    if serde_json::to_vec(args)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
        > MAX_ACTION_ARGS_BYTES
    {
        return Err("browser action arguments are too large".to_string());
    }
    if forbidden_key(args) {
        return Err("browser action arguments contain a forbidden field".to_string());
    }
    let object = args.as_object().ok_or("args must be a JSON object")?;
    let allowed: &[&str] = match action {
        "click" => &["x", "y", "button"],
        "hover" => &["x", "y"],
        "fill" => &["value"],
        "scroll" => &["deltaX", "deltaY"],
        "press" => &["key"],
        "select" => &["value"],
        "focus" => &[],
        _ => return Err("unknown browser action".to_string()),
    };
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unknown field: {key}"));
    }
    Ok(match action {
        "click" => {
            let button = match object.get("button") {
                None | Some(Value::Null) => "left".to_string(),
                Some(Value::String(text))
                    if matches!(text.as_str(), "left" | "right" | "middle") =>
                {
                    text.clone()
                }
                _ => return Err("button must be left, right or middle".to_string()),
            };
            BrowserAction::Click {
                x: number(object.get("x"), "x")?,
                y: number(object.get("y"), "y")?,
                button,
            }
        }
        "hover" => BrowserAction::Hover {
            x: number(object.get("x"), "x")?,
            y: number(object.get("y"), "y")?,
        },
        "fill" => BrowserAction::Fill {
            value: text(object.get("value"), "value")?,
        },
        "scroll" => BrowserAction::Scroll {
            delta_x: number(object.get("deltaX"), "deltaX")?,
            delta_y: number(object.get("deltaY"), "deltaY")?,
        },
        "press" => {
            let key = text(object.get("key"), "key")?;
            if key.is_empty() {
                return Err("key must not be empty".to_string());
            }
            BrowserAction::Press { key }
        }
        "select" => BrowserAction::Select {
            value: text(object.get("value"), "value")?,
        },
        "focus" => BrowserAction::Focus,
        _ => return Err("unknown browser action".to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab() -> Tab {
        Tab {
            target_id: "target-1".to_string(),
            session_id: "flat-1".to_string(),
            url: "http://example.test".to_string(),
            title: String::new(),
            focused: true,
        }
    }

    #[test]
    fn whitelist_rejects_evaluate_cdp_and_urls() {
        for action in ["evaluate", "cdp", "navigate", "open", "screenshot"] {
            assert!(parse_action(action, &json!({})).is_err());
        }
        assert!(parse_action("fill", &json!({"url": "http://x"})).is_err());
        assert!(parse_action("fill", &json!({"expression": "1+1"})).is_err());
        assert!(parse_action("fill", &json!({"value": "x", "eval": "1"})).is_err());
        assert!(parse_action("click", &json!({"x": 1})).is_err());
        assert!(parse_action("focus", &json!({"x": 1})).is_err());
        assert!(parse_action("fill", &json!({"value": "x".repeat(5000)})).is_err());
        assert!(parse_action("press", &json!({"key": ""})).is_err());
    }

    #[test]
    fn valid_actions_map_to_fixed_cdp_commands() {
        assert_eq!(
            parse_action("click", &json!({"x": 10, "y": 20})).unwrap(),
            BrowserAction::Click {
                x: 10.0,
                y: 20.0,
                button: "left".to_string()
            }
        );
        let fill = parse_action("fill", &json!({"value": "typed"})).unwrap();
        let commands = fill.to_cdp(&tab());
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].0, "Input.insertText");
        assert_eq!(commands[0].1["text"], "typed");
        let select = parse_action("select", &json!({"value": "b"})).unwrap();
        let commands = select.to_cdp(&tab());
        assert_eq!(commands[0].0, "Runtime.evaluate");
        assert!(commands[0].1["expression"]
            .as_str()
            .unwrap()
            .contains("\"b\""));
        let focus = parse_action("focus", &json!({})).unwrap();
        assert_eq!(focus.to_cdp(&tab())[0].1["targetId"], "target-1");
    }
}
