//! Strict-subset JSON Schema validation for MCP event schemas.
//! Anything outside the supported keyword subset fails closed: an
//! uncompilable or unsupported schema is an error, never a pass.

use serde_json::Value;

#[derive(Debug)]
enum SchemaError {
    Mismatch(String),
    Unsupported(String),
}

type SchemaResult = Result<(), SchemaError>;

fn unsupported(message: impl Into<String>) -> SchemaError {
    SchemaError::Unsupported(message.into())
}

fn mismatch(message: impl Into<String>) -> SchemaError {
    SchemaError::Mismatch(message.into())
}

const METADATA_KEYWORDS: &[&str] = &[
    "title",
    "description",
    "default",
    "examples",
    "$schema",
    "$id",
    "$comment",
    "readOnly",
    "writeOnly",
    "deprecated",
];

const SUPPORTED_KEYWORDS: &[&str] = &[
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "minProperties",
    "maxProperties",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
];

fn json_equal(left: &Value, right: &Value) -> bool {
    if left == right {
        return true;
    }
    match (left.as_f64(), right.as_f64()) {
        (Some(a), Some(b)) => a == b && left.is_number() && right.is_number(),
        _ => false,
    }
}

fn schema_type_names(schema: &Value) -> Result<Vec<String>, SchemaError> {
    match schema.get("type") {
        None => Ok(Vec::new()),
        Some(Value::String(name)) => Ok(vec![name.clone()]),
        Some(Value::Array(items)) if items.is_empty() => {
            Err(unsupported("schema type array must be non-empty"))
        }
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(name) => out.push(name.to_string()),
                    None => return Err(unsupported("schema type entries must be strings")),
                }
            }
            Ok(out)
        }
        Some(_) => Err(unsupported("schema type must be a string or array")),
    }
}

fn known_type(name: &str) -> bool {
    matches!(
        name,
        "string" | "number" | "integer" | "boolean" | "object" | "array" | "null"
    )
}

fn is_integer_value(value: &Value) -> bool {
    match value {
        Value::Number(number) => {
            number.is_i64()
                || number.is_u64()
                || number
                    .as_f64()
                    .is_some_and(|float| float.is_finite() && float.fract() == 0.0)
        }
        _ => false,
    }
}

fn type_matches(name: &str, instance: &Value) -> bool {
    match name {
        "string" => instance.is_string(),
        "number" => instance.is_number(),
        "integer" => is_integer_value(instance),
        "boolean" => instance.is_boolean(),
        "object" => instance.is_object(),
        "array" => instance.is_array(),
        "null" => instance.is_null(),
        _ => false,
    }
}

fn non_negative_int(schema: &Value, key: &str) -> Result<Option<u64>, SchemaError> {
    match schema.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| unsupported(format!("schema {key} must be a non-negative integer"))),
    }
}

fn numeric_bound(schema: &Value, key: &str) -> Result<Option<f64>, SchemaError> {
    match schema.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|_| value.is_number())
            .map(Some)
            .ok_or_else(|| unsupported(format!("schema {key} must be a number"))),
    }
}

/// Structural compile check, independent of any instance: unknown keywords,
/// `$ref`, `pattern`, `format`, tuple `items` and malformed keyword values
/// are all rejected instead of being silently ignored.
pub fn check_schema_structure(schema: &Value, depth: usize) -> Result<(), String> {
    check_schema_inner(schema, depth).map_err(|error| match error {
        SchemaError::Unsupported(message) => message,
        SchemaError::Mismatch(message) => message,
    })
}

fn check_schema_inner(schema: &Value, depth: usize) -> SchemaResult {
    if depth > 32 {
        return Err(unsupported("schema nesting is too deep"));
    }
    match schema {
        Value::Bool(_) => return Ok(()),
        Value::Object(map) => {
            for key in map.keys() {
                if !METADATA_KEYWORDS.contains(&key.as_str())
                    && !SUPPORTED_KEYWORDS.contains(&key.as_str())
                {
                    return Err(unsupported(format!("unsupported schema keyword: {key}")));
                }
            }
        }
        _ => return Err(unsupported("schema must be an object or boolean")),
    }
    for name in schema_type_names(schema)? {
        if !known_type(&name) {
            return Err(unsupported(format!("unknown schema type: {name}")));
        }
    }
    if let Some(values) = schema.get("enum") {
        match values.as_array() {
            Some(items) if !items.is_empty() => {}
            _ => return Err(unsupported("schema enum must be a non-empty array")),
        }
    }
    for key in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        numeric_bound(schema, key)?;
    }
    if let Some(multiple) = numeric_bound(schema, "multipleOf")? {
        if multiple <= 0.0 {
            return Err(unsupported("schema multipleOf must be > 0"));
        }
    }
    for key in [
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    ] {
        non_negative_int(schema, key)?;
    }
    const SCHEMA_LIST_KEYS: &[&str] = &["allOf", "anyOf", "oneOf"];
    for key in SCHEMA_LIST_KEYS {
        if let Some(list) = schema.get(*key) {
            match list.as_array() {
                Some(items) if !items.is_empty() => {
                    for item in items {
                        check_schema_inner(item, depth + 1)?;
                    }
                }
                _ => {
                    return Err(unsupported(format!(
                        "schema {key} must be a non-empty array of schemas"
                    )))
                }
            }
        }
    }
    if let Some(inner) = schema.get("not") {
        check_schema_inner(inner, depth + 1)?;
    }
    if let Some(properties) = schema.get("properties") {
        let object = properties
            .as_object()
            .ok_or_else(|| unsupported("schema properties must be an object"))?;
        for subschema in object.values() {
            check_schema_inner(subschema, depth + 1)?;
        }
    }
    if let Some(required) = schema.get("required") {
        match required.as_array() {
            Some(items) if items.iter().all(|item| item.is_string()) => {}
            _ => return Err(unsupported("schema required must be an array of strings")),
        }
    }
    if let Some(additional) = schema.get("additionalProperties") {
        match additional {
            Value::Bool(_) => {}
            other => check_schema_inner(other, depth + 1)?,
        }
    }
    if let Some(items) = schema.get("items") {
        match items {
            Value::Bool(_) => {}
            Value::Object(_) => check_schema_inner(items, depth + 1)?,
            _ => return Err(unsupported("schema items must be a schema object")),
        }
    }
    Ok(())
}

fn escape_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn validate_instance(instance: &Value, schema: &Value, depth: usize, ptr: &str) -> SchemaResult {
    if depth > 32 {
        return Err(unsupported("schema nesting is too deep"));
    }
    match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => return Err(mismatch("schema rejects every value")),
        Value::Object(_) => {}
        _ => return Err(unsupported("schema must be an object or boolean")),
    }
    let types = schema_type_names(schema)?;
    if !types.is_empty() && !types.iter().any(|name| type_matches(name, instance)) {
        return Err(mismatch(format!(
            "{ptr}: expected type {}",
            types.join("|")
        )));
    }
    if let Some(choices) = schema.get("enum").and_then(Value::as_array) {
        if !choices.iter().any(|choice| json_equal(choice, instance)) {
            return Err(mismatch(format!(
                "{ptr}: value is not one of the allowed values"
            )));
        }
    }
    if let Some(expected) = schema.get("const") {
        if !json_equal(expected, instance) {
            return Err(mismatch(format!(
                "{ptr}: value does not equal the constant"
            )));
        }
    }
    // Combinators. An unsupported branch fails the whole validation closed
    // rather than counting as a plain mismatch.
    if let Some(list) = schema.get("allOf").and_then(Value::as_array) {
        for subschema in list {
            validate_instance(instance, subschema, depth + 1, ptr)?;
        }
    }
    if let Some(list) = schema.get("anyOf").and_then(Value::as_array) {
        let mut saw_unsupported: Option<SchemaError> = None;
        let mut matched = false;
        for subschema in list {
            match validate_instance(instance, subschema, depth + 1, ptr) {
                Ok(()) => matched = true,
                Err(SchemaError::Unsupported(message)) => {
                    saw_unsupported = Some(unsupported(message))
                }
                Err(SchemaError::Mismatch(_)) => {}
            }
        }
        if let Some(error) = saw_unsupported {
            return Err(error);
        }
        if !matched {
            return Err(mismatch("value matches none of anyOf"));
        }
    }
    if let Some(list) = schema.get("oneOf").and_then(Value::as_array) {
        let mut matches_count = 0usize;
        for subschema in list {
            match validate_instance(instance, subschema, depth + 1, ptr) {
                Ok(()) => matches_count += 1,
                Err(SchemaError::Unsupported(message)) => return Err(unsupported(message)),
                Err(SchemaError::Mismatch(_)) => {}
            }
        }
        if matches_count != 1 {
            return Err(mismatch("value must match exactly one of oneOf"));
        }
    }
    if let Some(inner) = schema.get("not") {
        match validate_instance(instance, inner, depth + 1, ptr) {
            Ok(()) => return Err(mismatch("value matches the forbidden `not` schema")),
            Err(SchemaError::Unsupported(message)) => return Err(unsupported(message)),
            Err(SchemaError::Mismatch(_)) => {}
        }
    }
    if let Some(number) = instance.as_f64().filter(|_| instance.is_number()) {
        if let Some(minimum) = numeric_bound(schema, "minimum")? {
            if number < minimum {
                return Err(mismatch(format!("{ptr}: value is below minimum {minimum}")));
            }
        }
        if let Some(maximum) = numeric_bound(schema, "maximum")? {
            if number > maximum {
                return Err(mismatch(format!("{ptr}: value is above maximum {maximum}")));
            }
        }
        if let Some(exclusive) = numeric_bound(schema, "exclusiveMinimum")? {
            if number <= exclusive {
                return Err(mismatch(format!("{ptr}: value is not above {exclusive}")));
            }
        }
        if let Some(exclusive) = numeric_bound(schema, "exclusiveMaximum")? {
            if number >= exclusive {
                return Err(mismatch(format!("{ptr}: value is not below {exclusive}")));
            }
        }
        if let Some(multiple) = numeric_bound(schema, "multipleOf")? {
            let quotient = number / multiple;
            if (quotient - quotient.round()).abs() > 1e-9 {
                return Err(mismatch(format!(
                    "{ptr}: value is not a multiple of {multiple}"
                )));
            }
        }
    }
    if let Some(text) = instance.as_str() {
        let length = text.chars().count() as u64;
        if let Some(minimum) = non_negative_int(schema, "minLength")? {
            if length < minimum {
                return Err(mismatch("string is shorter than minLength"));
            }
        }
        if let Some(maximum) = non_negative_int(schema, "maxLength")? {
            if length > maximum {
                return Err(mismatch("string is longer than maxLength"));
            }
        }
    }
    if let Some(items) = instance.as_array() {
        if let Some(minimum) = non_negative_int(schema, "minItems")? {
            if (items.len() as u64) < minimum {
                return Err(mismatch("array has fewer than minItems"));
            }
        }
        if let Some(maximum) = non_negative_int(schema, "maxItems")? {
            if (items.len() as u64) > maximum {
                return Err(mismatch("array has more than maxItems"));
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for (index, item) in items.iter().enumerate() {
                let child = format!("{ptr}/{index}");
                validate_instance(item, item_schema, depth + 1, &child)?;
            }
        }
    }
    if let Some(object) = instance.as_object() {
        if let Some(minimum) = non_negative_int(schema, "minProperties")? {
            if (object.len() as u64) < minimum {
                return Err(mismatch("object has fewer than minProperties"));
            }
        }
        if let Some(maximum) = non_negative_int(schema, "maxProperties")? {
            if (object.len() as u64) > maximum {
                return Err(mismatch("object has more than maxProperties"));
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for name in required {
                if let Some(name) = name.as_str() {
                    if !object.contains_key(name) {
                        return Err(mismatch(format!("{ptr}: missing required property {name}")));
                    }
                }
            }
        }
        let additional = schema.get("additionalProperties");
        for (key, value) in object {
            let declared = properties.and_then(|props| props.get(key));
            let child = format!("{ptr}/{}", escape_pointer(key));
            match (declared, additional) {
                (Some(subschema), _) => validate_instance(value, subschema, depth + 1, &child)?,
                (None, Some(Value::Bool(true)) | None) => {}
                (None, Some(Value::Bool(false))) => {
                    return Err(mismatch(format!(
                        "{child}: additional property is not allowed"
                    )))
                }
                (None, Some(subschema)) => validate_instance(value, subschema, depth + 1, &child)?,
            }
        }
    }
    Ok(())
}

/// Validate `instance` against `schema`. The schema is compile-checked first;
/// anything outside the supported subset fails closed as an error, never as
/// a silent pass.
pub fn validate_schema(instance: &Value, schema: &Value) -> Result<(), String> {
    check_schema_structure(schema, 0)?;
    validate_instance(instance, schema, 0, "").map_err(|error| match error {
        SchemaError::Mismatch(message) => message,
        SchemaError::Unsupported(message) => format!("unsupported schema: {message}"),
    })
}
