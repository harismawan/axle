//! Guards the hand-written `schema/axle.schema.json` against drift from the serde config
//! structs in `src/config/mod.rs`.
//!
//! The schema is not generated (no `schemars`, per the zero-new-dependency rule), so these
//! tests are what keeps it honest:
//! - every struct field has a schema property and vice versa,
//! - every schema `default` equals what serde actually produces for an omitted field,
//! - the checked-in `axle.yaml` satisfies the schema,
//! - the schema only uses the keyword subset that this file (and schema consumers such as
//!   the config editor) know how to evaluate.

use axle::config::duration::parse_duration;
use axle::config::{interpolate_env_with, GatewayConfig};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::Path;

/// Keywords a schema node may use. Adding a keyword here means implementing it in
/// `validate` below and in every schema consumer.
const SUPPORTED_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "anyOf",
    "enum",
    "default",
    "examples",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "minItems",
    "maxItems",
    "format",
    "writeOnly",
];

fn load_schema() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/axle.schema.json");
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("schema/axle.schema.json must be valid JSON")
}

/// Follow a `#/$defs/Name` reference, recording which definitions were reached.
fn resolve<'a>(root: &'a Value, node: &'a Value, seen: &mut BTreeSet<String>) -> &'a Value {
    match node.get("$ref").and_then(Value::as_str) {
        Some(reference) => {
            let name = reference
                .strip_prefix("#/$defs/")
                .unwrap_or_else(|| panic!("unsupported $ref '{reference}'"));
            seen.insert(name.to_string());
            root["$defs"]
                .get(name)
                .unwrap_or_else(|| panic!("$ref to missing definition '{name}'"))
        }
        None => node,
    }
}

fn type_names(node: &Value) -> Vec<&str> {
    match node.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// The non-`null` alternatives of a node: the `anyOf` branches, or the node itself.
fn branches<'a>(root: &'a Value, node: &'a Value, seen: &mut BTreeSet<String>) -> Vec<&'a Value> {
    let node = resolve(root, node, seen);
    match node.get("anyOf").and_then(Value::as_array) {
        Some(alternatives) => alternatives
            .iter()
            .map(|alt| resolve(root, alt, seen))
            .filter(|alt| type_names(alt) != ["null"])
            .collect(),
        None => vec![node],
    }
}

fn primary_type(node: &Value) -> Option<&str> {
    type_names(node).into_iter().find(|t| *t != "null")
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_matches(node: &Value, value: &Value) -> bool {
    let names = type_names(node);
    let actual = json_type(value);
    names.is_empty()
        || names.contains(&actual)
        || (actual == "integer" && names.contains(&"number"))
}

/// A node is structural when it (or an array item) is an object with declared properties.
/// Structural nodes are always instantiated so their own fields can be checked.
fn is_structural(root: &Value, node: &Value) -> bool {
    let mut seen = BTreeSet::new();
    branches(root, node, &mut seen).into_iter().any(|branch| {
        branch.get("properties").is_some()
            || branch
                .get("items")
                .is_some_and(|items| is_structural(root, items))
    })
}

fn is_nullable(root: &Value, node: &Value) -> bool {
    let mut seen = BTreeSet::new();
    let node = resolve(root, node, &mut seen);
    type_names(node).contains(&"null")
        || node
            .get("anyOf")
            .and_then(Value::as_array)
            .is_some_and(|alts| alts.iter().any(|alt| type_names(alt) == ["null"]))
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Populate every property so every struct field is exercised.
    Full,
    /// Populate only required leaves so serde fills in every default. Optional blocks
    /// (`tls`, `auth`, ...) are populated `nullable_depth` levels deep and omitted below
    /// that, so both their own default and the defaults inside them get compared.
    Skeleton { nullable_depth: usize },
}

const ALL_LEVELS: usize = usize::MAX;

/// Build an instance of `node` straight from the schema.
fn sample(root: &Value, node: &Value, mode: Mode) -> Value {
    let mut seen = BTreeSet::new();
    let all = branches(root, node, &mut seen);
    let branch = all.first().copied().unwrap_or(node);
    if let Some(first) = branch.get("enum").and_then(|e| e.get(0)) {
        return first.clone();
    }
    match primary_type(branch) {
        Some("object") => {
            let mut out = Map::new();
            if let Some(props) = branch.get("properties").and_then(Value::as_object) {
                let required: Vec<&str> = branch
                    .get("required")
                    .and_then(Value::as_array)
                    .map(|r| r.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                for (key, prop) in props {
                    let is_required = required.contains(&key.as_str());
                    let optional_block = !is_required && is_nullable(root, prop);
                    let (include, child_mode) = match mode {
                        Mode::Full => (true, mode),
                        Mode::Skeleton { nullable_depth } if optional_block => (
                            is_structural(root, prop) && nullable_depth > 0,
                            Mode::Skeleton {
                                nullable_depth: nullable_depth.saturating_sub(1),
                            },
                        ),
                        Mode::Skeleton { .. } => (is_required || is_structural(root, prop), mode),
                    };
                    if include {
                        out.insert(key.clone(), sample(root, prop, child_mode));
                    }
                }
            } else if let Some(values) =
                branch.get("additionalProperties").filter(|v| v.is_object())
            {
                out.insert("k".to_string(), sample(root, values, mode));
            }
            Value::Object(out)
        }
        Some("array") => {
            let items = branch.get("items").unwrap_or(&Value::Null);
            let mut seen = BTreeSet::new();
            Value::Array(
                branches(root, items, &mut seen)
                    .into_iter()
                    .map(|item| sample(root, item, mode))
                    .collect(),
            )
        }
        Some("string") => {
            if branch.get("format").and_then(Value::as_str) == Some("axle-duration") {
                json!("1s")
            } else {
                branch
                    .get("examples")
                    .and_then(|e| e.get(0))
                    .cloned()
                    .unwrap_or_else(|| json!("x"))
            }
        }
        Some("integer") => json!(branch
            .get("minimum")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .max(1)),
        Some("number") => json!(0.5),
        Some("boolean") => json!(true),
        _ => json!({ "k": 1 }),
    }
}

fn deserialize(instance: &Value, what: &str) -> Value {
    let cfg: GatewayConfig = serde_json::from_value(instance.clone()).unwrap_or_else(|e| {
        panic!(
            "{what} built from schema/axle.schema.json does not deserialize into GatewayConfig \
             (the schema has a property or type the config structs do not): {e}"
        )
    });
    serde_json::to_value(&cfg).expect("serialize GatewayConfig")
}

/// Walk a serialized config next to the schema and report every object whose keys differ
/// from the schema's `properties`.
fn check_keys(
    root: &Value,
    node: &Value,
    value: &Value,
    path: &str,
    seen: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let alternatives = branches(root, node, seen);
    let Some(branch) = alternatives
        .into_iter()
        .find(|b| type_matches(b, value) && json_type(value) != "null")
    else {
        return;
    };
    match value {
        Value::Object(map) => {
            if let Some(props) = branch.get("properties").and_then(Value::as_object) {
                let in_struct: BTreeSet<&str> = map.keys().map(String::as_str).collect();
                let in_schema: BTreeSet<&str> = props.keys().map(String::as_str).collect();
                for missing in in_struct.difference(&in_schema) {
                    errors.push(format!(
                        "{path}.{missing}: field exists in the config struct but not in the schema"
                    ));
                }
                for extra in in_schema.difference(&in_struct) {
                    errors.push(format!(
                        "{path}.{extra}: property exists in the schema but not in the config struct"
                    ));
                }
                for (key, prop) in props {
                    if let Some(child) = map.get(key) {
                        check_keys(root, prop, child, &format!("{path}.{key}"), seen, errors);
                    }
                }
            } else if let Some(values) =
                branch.get("additionalProperties").filter(|v| v.is_object())
            {
                for (key, child) in map {
                    check_keys(root, values, child, &format!("{path}.{key}"), seen, errors);
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = branch.get("items") {
                for (idx, child) in items.iter().enumerate() {
                    check_keys(
                        root,
                        item_schema,
                        child,
                        &format!("{path}[{idx}]"),
                        seen,
                        errors,
                    );
                }
            }
        }
        _ => {}
    }
}

fn same_value(prop: &Value, declared: &Value, actual: &Value) -> bool {
    if prop.get("format").and_then(Value::as_str) == Some("axle-duration") {
        if let (Some(a), Some(b)) = (declared.as_str(), actual.as_str()) {
            return parse_duration(a).ok() == parse_duration(b).ok() && parse_duration(a).is_ok();
        }
    }
    match (declared.as_f64(), actual.as_f64()) {
        (Some(a), Some(b)) => a == b,
        _ => declared == actual,
    }
}

/// For every property omitted from `input`, the schema `default` must equal what serde
/// produced in `output`.
fn check_defaults(
    root: &Value,
    node: &Value,
    input: &Value,
    output: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    let mut seen = BTreeSet::new();
    let alternatives = branches(root, node, &mut seen);
    let Some(branch) = alternatives.into_iter().find(|b| type_matches(b, input)) else {
        return;
    };
    match (input, output) {
        (Value::Object(given), Value::Object(produced)) => {
            let Some(props) = branch.get("properties").and_then(Value::as_object) else {
                return;
            };
            for (key, prop) in props {
                let here = format!("{path}.{key}");
                let actual = produced.get(key).unwrap_or(&Value::Null);
                match given.get(key) {
                    Some(child) => check_defaults(root, prop, child, actual, &here, errors),
                    None => match prop.get("default") {
                        None => errors.push(format!(
                            "{here}: optional property declares no `default` (serde produces {actual})"
                        )),
                        Some(declared) if !same_value(prop, declared, actual) => errors.push(
                            format!("{here}: schema default is {declared} but serde produces {actual}"),
                        ),
                        Some(_) => {}
                    },
                }
            }
        }
        (Value::Array(given), Value::Array(produced)) => {
            if let Some(item_schema) = branch.get("items") {
                for (idx, (child, actual)) in given.iter().zip(produced).enumerate() {
                    check_defaults(
                        root,
                        item_schema,
                        child,
                        actual,
                        &format!("{path}[{idx}]"),
                        errors,
                    );
                }
            }
        }
        _ => {}
    }
}

/// Collect the JSON pointer and allowed values of every string `enum` reached by `value`.
fn collect_enums(
    root: &Value,
    node: &Value,
    value: &Value,
    pointer: &str,
    out: &mut Vec<(String, BTreeSet<String>)>,
) {
    let mut seen = BTreeSet::new();
    let alternatives = branches(root, node, &mut seen);
    let Some(branch) = alternatives.into_iter().find(|b| type_matches(b, value)) else {
        return;
    };
    match value {
        Value::String(_) => {
            if let Some(allowed) = branch.get("enum").and_then(Value::as_array) {
                let names = allowed.iter().filter_map(Value::as_str).map(String::from);
                out.push((pointer.to_string(), names.collect()));
            }
        }
        Value::Object(map) => {
            if let Some(props) = branch.get("properties").and_then(Value::as_object) {
                for (key, child) in map {
                    if let Some(prop) = props.get(key) {
                        collect_enums(root, prop, child, &format!("{pointer}/{key}"), out);
                    }
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = branch.get("items") {
                for (idx, child) in items.iter().enumerate() {
                    collect_enums(root, item_schema, child, &format!("{pointer}/{idx}"), out);
                }
            }
        }
        _ => {}
    }
}

/// Collect the JSON pointer of every property the schema marks `required` in `value`.
fn collect_required(
    root: &Value,
    node: &Value,
    value: &Value,
    pointer: &str,
    out: &mut Vec<(String, String)>,
) {
    let mut seen = BTreeSet::new();
    let alternatives = branches(root, node, &mut seen);
    let Some(branch) = alternatives.into_iter().find(|b| type_matches(b, value)) else {
        return;
    };
    match value {
        Value::Object(map) => {
            for name in branch
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                out.push((pointer.to_string(), name.to_string()));
            }
            if let Some(props) = branch.get("properties").and_then(Value::as_object) {
                for (key, child) in map {
                    if let Some(prop) = props.get(key) {
                        collect_required(root, prop, child, &format!("{pointer}/{key}"), out);
                    }
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = branch.get("items") {
                for (idx, child) in items.iter().enumerate() {
                    collect_required(root, item_schema, child, &format!("{pointer}/{idx}"), out);
                }
            }
        }
        _ => {}
    }
}

/// Evaluate the supported keyword subset. Returns every violation found.
fn validate(root: &Value, node: &Value, value: &Value, path: &str, errors: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    let node = resolve(root, node, &mut seen);
    if let Some(alternatives) = node.get("anyOf").and_then(Value::as_array) {
        let mut best: Option<Vec<String>> = None;
        for alt in alternatives {
            let mut attempt = Vec::new();
            validate(root, alt, value, path, &mut attempt);
            if attempt.is_empty() {
                return;
            }
            if best.as_ref().is_none_or(|b| attempt.len() < b.len()) {
                best = Some(attempt);
            }
        }
        errors.extend(best.unwrap_or_default());
        return;
    }
    if !type_matches(node, value) {
        errors.push(format!(
            "{path}: expected {:?}, got {}",
            type_names(node),
            json_type(value)
        ));
        return;
    }
    if let Some(allowed) = node.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            errors.push(format!("{path}: {value} is not one of {allowed:?}"));
        }
    }
    match value {
        Value::Object(map) => {
            let props = node.get("properties").and_then(Value::as_object);
            for name in node
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !map.contains_key(name) {
                    errors.push(format!("{path}.{name}: required property is missing"));
                }
            }
            for (key, child) in map {
                let here = format!("{path}.{key}");
                match (
                    props.and_then(|p| p.get(key)),
                    node.get("additionalProperties"),
                ) {
                    (Some(prop), _) => validate(root, prop, child, &here, errors),
                    (None, Some(Value::Bool(false))) => {
                        errors.push(format!("{here}: unknown property"))
                    }
                    (None, Some(extra)) if extra.is_object() => {
                        validate(root, extra, child, &here, errors)
                    }
                    _ => {}
                }
            }
        }
        Value::Array(items) => {
            let len = items.len() as u64;
            if node
                .get("minItems")
                .and_then(Value::as_u64)
                .is_some_and(|min| len < min)
            {
                errors.push(format!("{path}: fewer items than minItems"));
            }
            if node
                .get("maxItems")
                .and_then(Value::as_u64)
                .is_some_and(|max| len > max)
            {
                errors.push(format!("{path}: more items than maxItems"));
            }
            if let Some(item_schema) = node.get("items") {
                for (idx, child) in items.iter().enumerate() {
                    validate(root, item_schema, child, &format!("{path}[{idx}]"), errors);
                }
            }
        }
        Value::Number(n) => {
            let n = n.as_f64().unwrap_or(f64::NAN);
            let bound = |key: &str| node.get(key).and_then(Value::as_f64);
            if bound("minimum").is_some_and(|min| n < min) {
                errors.push(format!("{path}: {n} is below minimum"));
            }
            if bound("maximum").is_some_and(|max| n > max) {
                errors.push(format!("{path}: {n} is above maximum"));
            }
            if bound("exclusiveMinimum").is_some_and(|min| n <= min) {
                errors.push(format!("{path}: {n} is not above exclusiveMinimum"));
            }
        }
        Value::String(s) if node.get("format").and_then(Value::as_str) == Some("axle-duration") => {
            if let Err(e) = parse_duration(s) {
                errors.push(format!("{path}: {e}"));
            }
        }
        _ => {}
    }
}

/// Visit every schema node (not property-name maps or literal values).
fn walk_schema(node: &Value, path: &str, visit: &mut dyn FnMut(&Value, &str)) {
    let Some(obj) = node.as_object() else {
        return;
    };
    visit(node, path);
    for key in ["properties", "$defs"] {
        if let Some(children) = obj.get(key).and_then(Value::as_object) {
            for (name, child) in children {
                walk_schema(child, &format!("{path}/{key}/{name}"), visit);
            }
        }
    }
    for key in ["items", "additionalProperties"] {
        if let Some(child) = obj.get(key) {
            walk_schema(child, &format!("{path}/{key}"), visit);
        }
    }
    if let Some(alternatives) = obj.get("anyOf").and_then(Value::as_array) {
        for (idx, child) in alternatives.iter().enumerate() {
            walk_schema(child, &format!("{path}/anyOf/{idx}"), visit);
        }
    }
}

fn assert_no_errors(errors: Vec<String>, what: &str) {
    assert!(
        errors.is_empty(),
        "{what} ({} problem(s)) — update schema/axle.schema.json:\n  {}",
        errors.len(),
        errors.join("\n  ")
    );
}

#[test]
fn schema_uses_only_supported_keywords() {
    let schema = load_schema();
    let mut errors = Vec::new();
    walk_schema(&schema, "#", &mut |node, path| {
        for key in node.as_object().expect("schema node").keys() {
            if !SUPPORTED_KEYWORDS.contains(&key.as_str()) {
                errors.push(format!("{path}: unsupported keyword '{key}'"));
            }
        }
        if node.get("properties").is_some()
            && node.get("additionalProperties") != Some(&json!(false))
        {
            errors.push(format!(
                "{path}: object with `properties` must set `additionalProperties: false` \
                 (config structs use deny_unknown_fields)"
            ));
        }
    });
    assert_no_errors(errors, "schema uses keywords outside the supported subset");
}

#[test]
fn schema_properties_match_config_structs() {
    let schema = load_schema();
    let serialized = deserialize(
        &sample(&schema, &schema, Mode::Full),
        "fully populated instance",
    );

    let mut seen = BTreeSet::new();
    let mut errors = Vec::new();
    check_keys(
        &schema,
        &schema,
        &serialized,
        "config",
        &mut seen,
        &mut errors,
    );

    let defined: BTreeSet<String> = schema["$defs"]
        .as_object()
        .expect("$defs")
        .keys()
        .cloned()
        .collect();
    for unused in defined.difference(&seen) {
        errors.push(format!("$defs/{unused}: definition is never referenced"));
    }
    assert_no_errors(errors, "schema properties differ from the config structs");
}

#[test]
fn schema_defaults_match_serde_defaults() {
    let schema = load_schema();
    let deepest = sample(
        &schema,
        &schema,
        Mode::Skeleton {
            nullable_depth: ALL_LEVELS,
        },
    );

    let mut errors = BTreeSet::new();
    let mut reached_deepest = false;
    for nullable_depth in 0..32 {
        let skeleton = sample(&schema, &schema, Mode::Skeleton { nullable_depth });
        let serialized = deserialize(&skeleton, "skeleton instance");
        let mut found = Vec::new();
        check_defaults(
            &schema,
            &schema,
            &skeleton,
            &serialized,
            "config",
            &mut found,
        );
        errors.extend(found);
        if skeleton == deepest {
            reached_deepest = true;
            break;
        }
    }
    assert!(
        reached_deepest,
        "optional blocks nest deeper than this test walks"
    );
    assert_no_errors(
        errors.into_iter().collect(),
        "schema defaults differ from the serde defaults",
    );
}

/// Drop every non-nullable property whose value is an empty object.
fn strip_empty_structs(root: &Value, node: &Value, value: &Value) -> Value {
    let mut seen = BTreeSet::new();
    let alternatives = branches(root, node, &mut seen);
    let Some(branch) = alternatives.into_iter().find(|b| type_matches(b, value)) else {
        return value.clone();
    };
    match value {
        Value::Object(map) => {
            let Some(props) = branch.get("properties").and_then(Value::as_object) else {
                return value.clone();
            };
            let mut out = Map::new();
            for (key, child) in map {
                let Some(prop) = props.get(key) else {
                    out.insert(key.clone(), child.clone());
                    continue;
                };
                let stripped = strip_empty_structs(root, prop, child);
                let is_empty_struct = stripped.as_object().is_some_and(Map::is_empty)
                    && is_structural(root, prop)
                    && !is_nullable(root, prop);
                if !is_empty_struct {
                    out.insert(key.clone(), stripped);
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => match branch.get("items") {
            Some(item_schema) => Value::Array(
                items
                    .iter()
                    .map(|child| strip_empty_structs(root, item_schema, child))
                    .collect(),
            ),
            None => value.clone(),
        },
        _ => value.clone(),
    }
}

/// Tools that write sparse files (only non-default fields) drop a block such as `server`
/// once all of its fields are defaults. That is only safe when an omitted block loads the
/// same as an empty one, i.e. the struct's `Default` impl agrees with its field defaults.
#[test]
fn omitted_blocks_load_the_same_as_empty_blocks() {
    let schema = load_schema();
    let deepest = sample(
        &schema,
        &schema,
        Mode::Skeleton {
            nullable_depth: ALL_LEVELS,
        },
    );
    let mut stripped_any = false;
    for nullable_depth in 0..32 {
        let with_empty = sample(&schema, &schema, Mode::Skeleton { nullable_depth });
        let without = strip_empty_structs(&schema, &schema, &with_empty);
        stripped_any |= without != with_empty;
        assert_eq!(
            deserialize(&without, "sparse instance"),
            deserialize(&with_empty, "skeleton instance"),
            "omitting an empty block changes the loaded config (a struct `Default` impl \
             disagrees with its serde field defaults)"
        );
        if with_empty == deepest {
            assert!(
                stripped_any,
                "expected the skeleton to contain empty blocks"
            );
            return;
        }
    }
    panic!("optional blocks nest deeper than this test walks");
}

/// A property is `required` in the schema exactly when serde refuses to load without it.
/// (Optional properties are covered by `schema_defaults_match_serde_defaults`, which loads
/// a document that omits all of them.)
#[test]
fn schema_required_properties_match_serde() {
    let schema = load_schema();
    let full = sample(&schema, &schema, Mode::Full);
    let mut required = Vec::new();
    collect_required(&schema, &schema, &full, "", &mut required);
    assert!(
        required.len() > 10,
        "expected required properties, found {}",
        required.len()
    );

    let mut errors = Vec::new();
    for (pointer, name) in required {
        let mut probe = full.clone();
        let parent = probe.pointer_mut(&pointer).and_then(Value::as_object_mut);
        parent.expect("required pointer resolves").remove(&name);
        if serde_json::from_value::<GatewayConfig>(probe).is_ok() {
            errors.push(format!(
                "{pointer}/{name}: schema marks it required but the config loads without it"
            ));
        }
    }
    assert_no_errors(
        errors,
        "schema `required` lists differ from the config structs",
    );
}

/// String enums whose field is a plain `String` in the config struct: the allowed values
/// are enforced by `src/config/validate.rs`, so they are checked against validation instead
/// of serde. Each entry is (pointer in the fully populated sample, YAML template with a
/// `{value}` placeholder).
const VALIDATED_ENUMS: &[(&str, &str)] = &[(
    "/endpoints/0/redirect/scheme",
    "endpoints:\n  - path: \"/old\"\n    redirect:\n      scheme: \"{value}\"\n",
)];

/// Each string `enum` must list exactly the variants serde accepts. The variant list is
/// read back from serde's own "unknown variant" error for a value that cannot exist.
#[test]
fn schema_enums_match_serde_variants() {
    const PROBE: &str = "__schema_probe__";
    let schema = load_schema();
    let full = sample(&schema, &schema, Mode::Full);
    let mut enums = Vec::new();
    collect_enums(&schema, &schema, &full, "", &mut enums);
    assert!(
        enums.len() > 10,
        "expected to find the config enums, found {}",
        enums.len()
    );

    let mut errors = Vec::new();
    for (pointer, declared) in enums {
        if let Some((_, template)) = VALIDATED_ENUMS.iter().find(|(p, _)| *p == pointer) {
            let load = |value: &str| {
                GatewayConfig::from_yaml_str_with_env(&template.replace("{value}", value), |_| None)
            };
            for value in &declared {
                if let Err(e) = load(value) {
                    errors.push(format!(
                        "{pointer}: validation rejects schema value '{value}': {e}"
                    ));
                }
            }
            if load(PROBE).is_ok() {
                errors.push(format!(
                    "{pointer}: validation accepts a value outside the schema enum"
                ));
            }
            continue;
        }
        let mut probe = full.clone();
        *probe.pointer_mut(&pointer).expect("enum pointer resolves") = json!(PROBE);
        let message = match serde_json::from_value::<GatewayConfig>(probe) {
            Ok(_) => {
                errors.push(format!(
                    "{pointer}: schema declares an enum but serde accepts any string"
                ));
                continue;
            }
            Err(e) => e.to_string(),
        };
        let Some((_, expected)) = message.split_once("expected ") else {
            errors.push(format!("{pointer}: unexpected serde error '{message}'"));
            continue;
        };
        let accepted: BTreeSet<String> = expected
            .split('`')
            .skip(1)
            .step_by(2)
            .map(String::from)
            .collect();
        if !message.contains("unknown variant") || accepted != declared {
            errors.push(format!(
                "{pointer}: schema enum is {declared:?} but serde accepts {accepted:?} ({message})"
            ));
        }
    }
    assert_no_errors(errors, "schema enums differ from the serde enums");
}

#[test]
fn schema_defaults_and_samples_satisfy_their_own_constraints() {
    let schema = load_schema();
    let mut errors = Vec::new();
    walk_schema(&schema, "#", &mut |node, path| {
        if let Some(default) = node.get("default") {
            validate(
                &schema,
                node,
                default,
                &format!("{path}/default"),
                &mut errors,
            );
        }
        for example in node
            .get("examples")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            validate(
                &schema,
                node,
                example,
                &format!("{path}/examples"),
                &mut errors,
            );
        }
    });
    for mode in [
        Mode::Full,
        Mode::Skeleton {
            nullable_depth: ALL_LEVELS,
        },
    ] {
        let instance = sample(&schema, &schema, mode);
        validate(&schema, &schema, &instance, "sample", &mut errors);
        let serialized = deserialize(&instance, "sample instance");
        validate(&schema, &schema, &serialized, "serialized", &mut errors);
    }
    assert_no_errors(errors, "schema is not self-consistent");
}

#[test]
fn checked_in_axle_yaml_satisfies_schema() {
    let schema = load_schema();
    let raw = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("axle.yaml"))
        .expect("read checked-in axle.yaml");
    let lookup = |name: &str| match name {
        "JWT_SECRET" => Some("0123456789abcdef0123456789abcdef".to_string()),
        "INTERNAL_API_KEY" => Some("test-internal-key".to_string()),
        _ => None,
    };

    // The document as written (sparse, the shape editors load and save).
    let document: Value = serde_saphyr::from_str(&interpolate_env_with(&raw, lookup))
        .expect("axle.yaml parses as YAML");
    let mut errors = Vec::new();
    validate(&schema, &schema, &document, "axle.yaml", &mut errors);

    // The fully resolved config (every field present, as serde sees it).
    let cfg = GatewayConfig::from_yaml_str_with_env(&raw, lookup).expect("axle.yaml is valid");
    let resolved = serde_json::to_value(&cfg).expect("serialize GatewayConfig");
    validate(&schema, &schema, &resolved, "resolved", &mut errors);

    assert_no_errors(errors, "checked-in axle.yaml violates the schema");
}

#[test]
fn schema_rejects_invalid_documents() {
    let schema = load_schema();
    let cases = [
        (
            "unknown property",
            json!({ "server": { "listen_addr": "0.0.0.0:80" } }),
        ),
        ("wrong type", json!({ "server": { "tcp_nodelay": "yes" } })),
        (
            "value outside enum",
            json!({ "logging": { "format": "xml" } }),
        ),
        (
            "number outside range",
            json!({ "tracing": { "sample_ratio": 1.5 } }),
        ),
        (
            "malformed duration",
            json!({ "server": { "timeout": "3 parsecs" } }),
        ),
        (
            "missing required property",
            json!({ "endpoints": [{ "method": "GET" }] }),
        ),
        (
            "bad status code",
            json!({ "server": { "https_redirect": { "status_code": 200 } } }),
        ),
        (
            "bad weighted host",
            json!({ "endpoints": [{ "path": "/", "backends": [{ "hosts": [{ "weight": 2 }] }] }] }),
        ),
    ];
    for (name, document) in cases {
        let mut errors = Vec::new();
        validate(&schema, &schema, &document, "doc", &mut errors);
        assert!(
            !errors.is_empty(),
            "schema must reject a document with a {name}: {document}"
        );
    }
}
