use super::*;

#[test]
fn decision_call_shape_is_minimal() {
    // A model id that selects an agentic layer still gets none here: the
    // decision shape takes only the operator task prompt and bounded input.
    let layer = crate::prompt_variants::layer_text(crate::prompt_variants::ModelSelector {
        provider: "openai",
        model_id: "gpt-6.3-astra",
        alias: "gpt-6.3-astra",
        override_text: None,
    });
    assert!(!layer.is_empty());
    let messages = decision_messages("Classify the input into a or b.", "hello");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], "Classify the input into a or b.");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "hello");
    let system = messages[0]["content"].as_str().unwrap();
    assert!(!system.contains(&layer));
    for marker in [
        "You are Hans",
        "Rules:",
        "Sandbox user:",
        "Model guidance (",
    ] {
        assert!(!system.contains(marker), "{marker}");
    }
}

#[test]
fn decision_labels_are_parsed_strictly() {
    let labels = vec!["a".to_string(), "b".to_string()];
    assert_eq!(parse_label(" a\n", &labels), Some("a".to_string()));
    assert_eq!(
        parse_label("{\"label\":\"b\"}", &labels),
        Some("b".to_string())
    );
    assert_eq!(parse_label("c", &labels), None);
    assert_eq!(parse_label("{\"label\":\"a\",\"x\":1}", &labels), None);
}
