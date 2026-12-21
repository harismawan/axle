//! Guards the hand-written `schema/axle.schema.json` against drift from the serde config
//! structs in `src/config/mod.rs` and the field rules in `src/config/validate.rs`.
//!
//! The schema is not generated (no `schemars`, per the zero-new-dependency rule), so these
//! tests are what keeps it honest. Guarded, i.e. a test here fails on drift:
//! - fields: every struct field has a schema property and vice versa,
//! - defaults: every schema `default` equals what serde produces for an omitted field,
//! - nullability and `required`: a property accepts `null` / may be omitted exactly when
//!   serde agrees,
//! - enum values: string enums against the serde variants (or against validation for the
//!   `VALIDATED_ENUMS` fields), integer enums against validation,
//! - numeric ranges and item counts: the values on both sides of every `minimum`,
//!   `maximum`, `exclusiveMinimum`, `minItems`, and `maxItems` are loaded and validated by
//!   axle itself (`RANGE_EXCEPTIONS` lists the differences that are by design),
//! - the zero-duration rule: a duration says "Must be greater than 0" exactly when axle
//!   rejects `0s`,
//! - the checked-in `axle.yaml` satisfies the schema,
//! - the schema only uses the keyword subset that this file (and schema consumers such as
//!   the config editor) know how to evaluate, and every property has a description.
//!
//! Still maintained by hand, with no test behind it:
//! - description text other than the zero-duration rule,
//! - string-format rules such as address, URL, host, and path syntax (the schema says
//!   `string`, `axle check` decides),
//! - duration upper bounds (365 days in general, 300s for `l4.tcp_drain_timeout`),
//! - cross-field rules, which the schema does not express at all.
//!
//! Struct fields are discovered through what `GatewayConfig` serializes to, so a serde
//! attribute that hides a field from the output would hide it from this guard as well;
//! `config_structs_use_no_serde_attribute_that_hides_fields` rejects those attributes.

use axle::config::duration::parse_duration;
use axle::config::validate::validate_config;
use axle::config::{interpolate_env_with, ConfigError, GatewayConfig};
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

/// Keywords allowed next to `$ref` or `anyOf`. `validate` evaluates nothing else there, so
/// a constraint written beside them would silently never apply.
const ANNOTATION_KEYWORDS: &[&str] = &["title", "description", "default", "examples"];

/// Values of `format` that this file and the schema consumers understand.
const SUPPORTED_FORMATS: &[&str] = &["axle-duration", "multiline"];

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

/// One value of an instance together with the schema node that describes it.
struct Site<'s, 'v> {
    /// JSON pointer of the value inside the instance.
    pointer: String,
    /// The schema node as written at this position (may be a `$ref` or `anyOf` wrapper).
    node: &'s Value,
    /// The resolved non-null alternative of `node` that matches the value.
    branch: &'s Value,
    value: &'v Value,
    /// True for a declared property of an object (not an array item or a map value).
    is_property: bool,
    /// True for a property its parent lists under `required`.
    is_required: bool,
}

/// Walk an instance next to the schema and record every value the schema describes.
fn collect_sites<'s, 'v>(
    root: &'s Value,
    node: &'s Value,
    value: &'v Value,
    pointer: &str,
    (is_property, is_required): (bool, bool),
    out: &mut Vec<Site<'s, 'v>>,
) {
    let mut seen = BTreeSet::new();
    let alternatives = branches(root, node, &mut seen);
    let Some(branch) = alternatives.into_iter().find(|b| type_matches(b, value)) else {
        return;
    };
    out.push(Site {
        pointer: pointer.to_string(),
        node,
        branch,
        value,
        is_property,
        is_required,
    });
    match value {
        Value::Object(map) => {
            if let Some(props) = branch.get("properties").and_then(Value::as_object) {
                let required: Vec<&str> = branch
                    .get("required")
                    .and_then(Value::as_array)
                    .map(|r| r.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                for (key, child) in map {
                    if let Some(prop) = props.get(key) {
                        let kind = (true, required.contains(&key.as_str()));
                        collect_sites(root, prop, child, &format!("{pointer}/{key}"), kind, out);
                    }
                }
            } else if let Some(values) =
                branch.get("additionalProperties").filter(|v| v.is_object())
            {
                for (key, child) in map {
                    let here = format!("{pointer}/{key}");
                    collect_sites(root, values, child, &here, (false, false), out);
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = branch.get("items") {
                for (idx, child) in items.iter().enumerate() {
                    let here = format!("{pointer}/{idx}");
                    collect_sites(root, item_schema, child, &here, (false, false), out);
                }
            }
        }
        _ => {}
    }
}

/// Identity of a schema node, to tell which nodes a walk over an instance reached.
fn node_id(node: &Value) -> usize {
    std::ptr::from_ref(node) as usize
}

/// Replacements applied to the fully populated sample before probing, because the sample
/// value is one axle rejects on its own and the error would hide what a probe of the same
/// field does. Each entry is (pointer, JSON value).
const BASE_FIXUPS: &[(&str, &str)] = &[
    // The sample string "x" is not a `host:port` target.
    ("/l4/tcp/0/backends", r#"["10.0.0.10:5432"]"#),
    ("/l4/udp/0/backends", r#"["10.0.0.20:51820"]"#),
];

/// The fully populated sample sets mutually exclusive things at once, so axle skips or
/// short-circuits the validation of a few fields. These overrides are applied (to the base
/// instance and to the probed one alike) while probing the fields they are listed for, so
/// that the probed field is really validated and is valid on its own.
fn probe_context(pointer: &str) -> &'static [(&'static str, &'static str)] {
    if pointer.starts_with("/endpoints/0/redirect/") {
        // `redirect` is only validated on an endpoint without `static_status` and
        // `static_files`.
        &[
            ("/endpoints/0/static_status", "null"),
            ("/endpoints/0/static_files", "null"),
        ]
    } else if pointer.starts_with("/endpoints/0/static_files/") {
        // `static_files` is only validated on an endpoint without `static_status`, and
        // the error about response caching on such an endpoint names
        // `static_files.max_memory_cache_bytes`.
        &[
            ("/endpoints/0/static_status", "null"),
            ("/endpoints/0/cache_ttl", "null"),
            ("/endpoints/0/cache_max_bytes", "null"),
            ("/endpoints/0/cache_stale_while_revalidate", "null"),
        ]
    } else if pointer == "/endpoints/0/static_status" {
        // Everything a `static_status` endpoint must not also set, so that no
        // "cannot configure both 'static_status' and ..." error names the probed field.
        &[
            ("/endpoints/0/redirect", "null"),
            ("/endpoints/0/static_files", "null"),
            ("/endpoints/0/mirror", "null"),
            ("/endpoints/0/cache_ttl", "null"),
            ("/endpoints/0/cache_max_bytes", "null"),
            ("/endpoints/0/cache_stale_while_revalidate", "null"),
            ("/endpoints/0/backends", "[]"),
        ]
    } else if pointer.ends_with("/cache_max_bytes") {
        // A cache budget must not exceed the gateway-wide budget (a cross-field rule), so
        // the gateway-wide budget is raised out of the way.
        &[("/server/cache_total_max_bytes", "9007199254740992")]
    } else {
        &[]
    }
}

/// The instance every boundary probe starts from: the fully populated sample with every
/// `disabled` switch off (a disabled cors / rate_limit / auth block is not validated) and
/// `BASE_FIXUPS` applied. It deserializes, but it is not a valid config.
fn probe_base(schema: &Value) -> Value {
    fn enable(value: &mut Value) {
        match value {
            Value::Object(map) => {
                if let Some(disabled) = map.get_mut("disabled") {
                    *disabled = json!(false);
                }
                map.values_mut().for_each(enable);
            }
            Value::Array(items) => items.iter_mut().for_each(enable),
            _ => {}
        }
    }
    let mut base = sample(schema, schema, Mode::Full);
    deserialize(&base, "fully populated instance");
    enable(&mut base);
    for (pointer, replacement) in BASE_FIXUPS {
        set_pointer(&mut base, pointer, replacement);
    }
    assert_eq!(
        base.pointer("/cluster/enabled"),
        Some(&json!(true)),
        "cluster validation only runs when cluster mode is enabled"
    );
    base
}

fn set_pointer(instance: &mut Value, pointer: &str, replacement: &str) {
    let parsed: Value = serde_json::from_str(replacement)
        .unwrap_or_else(|e| panic!("override for {pointer} is not JSON: {e}"));
    *instance
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("override pointer {pointer} is not in the sample")) = parsed;
}

/// What axle makes of an instance: `Err` when serde refuses to load it, otherwise the
/// `validate_config` error lines (none when the config is valid).
fn axle_errors(instance: &Value) -> Result<BTreeSet<String>, String> {
    let cfg: GatewayConfig = serde_json::from_value(instance.clone()).map_err(|e| e.to_string())?;
    match validate_config(&cfg) {
        Ok(()) => Ok(BTreeSet::new()),
        Err(ConfigError::Validation(lines)) => Ok(lines.into_iter().collect()),
        Err(other) => panic!("validate_config returned a non-validation error: {other}"),
    }
}

/// True when a `validate_config` error line is about the field at `pointer`: it is
/// reported for the same top-level block (`server`, `endpoints[0]`, ...) and names the
/// field.
fn mentions_field(line: &str, pointer: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let segments: Vec<&str> = pointer.split('/').skip(1).collect();
    let is_index = |segment: &&str| segment.parse::<usize>().is_ok();
    let Some(key) = segments.iter().rev().find(|s| !is_index(s)) else {
        return false;
    };
    let names_field = line.match_indices(key).any(|(at, _)| {
        !line[..at].chars().next_back().is_some_and(is_word)
            && !line[at + key.len()..].chars().next().is_some_and(is_word)
    });
    let same_block = match segments.as_slice() {
        [] | [_] => true,
        [block, index, ..] if is_index(index) => line
            .strip_prefix(&format!("{block}[{index}]"))
            .is_some_and(|rest| !rest.chars().next().is_some_and(is_word)),
        [block, ..] => line
            .strip_prefix(block)
            .is_some_and(|rest| !rest.chars().next().is_some_and(is_word)),
    };
    names_field && same_block
}

/// The base instance prepared for probing one field, with the errors axle already
/// reports for it.
struct ProbeGround<'a> {
    schema: &'a Value,
    /// Schema node of the probed field.
    node: &'a Value,
    pointer: &'a str,
    instance: Value,
    known_errors: BTreeSet<String>,
}

/// How the schema and axle judge one probed value. Empty lists mean "accepted".
struct Outcome {
    schema_errors: Vec<String>,
    axle_errors: Vec<String>,
}

impl Outcome {
    fn schema_accepts(&self) -> bool {
        self.schema_errors.is_empty()
    }

    fn axle_accepts(&self) -> bool {
        self.axle_errors.is_empty()
    }

    fn agrees(&self) -> bool {
        self.schema_accepts() == self.axle_accepts()
    }
}

impl<'a> ProbeGround<'a> {
    fn new(schema: &'a Value, base: &Value, site: &'a Site<'a, '_>) -> Self {
        let pointer = site.pointer.as_str();
        let mut instance = base.clone();
        for (target, replacement) in probe_context(pointer) {
            set_pointer(&mut instance, target, replacement);
        }
        let known_errors = axle_errors(&instance).unwrap_or_else(|e| {
            panic!("{pointer}: the instance to probe does not deserialize: {e}")
        });
        Self {
            schema,
            node: site.node,
            pointer,
            instance,
            known_errors,
        }
    }

    /// A rejected value is recognised by an error line that was not there before, which
    /// cannot work when axle already reports an error about the field. Returns that
    /// problem, if any.
    fn field_already_in_error(&self) -> Option<String> {
        let pointer = self.pointer;
        let line = self
            .known_errors
            .iter()
            .find(|line| mentions_field(line, pointer))?;
        let value = self.instance.pointer(pointer).unwrap_or(&Value::Null);
        Some(format!(
            "{pointer}: cannot be probed, because axle already reports an error about this \
             field for the sample value {value}: '{line}'. If that error is about this value \
             alone, the schema allows a value axle rejects (fix the schema). If it comes \
             from a conflict with another field of the fully populated sample, make the \
             field valid on its own with an entry in BASE_FIXUPS or probe_context"
        ))
    }

    /// Judge `value` for the probed field. The schema side is the field's own schema node.
    /// Axle rejects the value when serde refuses the instance that carries it, or when
    /// validation reports an error line it did not report before.
    fn try_value(&self, value: &Value) -> Outcome {
        let mut instance = self.instance.clone();
        *instance
            .pointer_mut(self.pointer)
            .expect("probed pointer resolves") = value.clone();
        let mut schema_errors = Vec::new();
        validate(self.schema, self.node, value, "value", &mut schema_errors);
        let axle_errors = match axle_errors(&instance) {
            Err(e) => vec![format!("does not deserialize: {e}")],
            Ok(lines) => lines.difference(&self.known_errors).cloned().collect(),
        };
        Outcome {
            schema_errors,
            axle_errors,
        }
    }
}

/// Keywords that limit a number or the length of an array.
const RANGE_KEYWORDS: &[&str] = &[
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "minItems",
    "maxItems",
];

/// 2^53, the end of the range in which every integer is exactly representable as a JSON
/// number. An integer without a `maximum` is probed with it: axle must accept at least
/// that much, which is what notices a `u32` or `u16` field that lost its `maximum`.
/// (`server.max_connections` does have a limit, tokio's `Semaphore::MAX_PERMITS` = 2^61 - 1.
/// It is above this probe and deliberately not in the schema, because a JSON number cannot
/// express it exactly. The `usize` fields make this probe assume a 64-bit target, like
/// every target axle is built for.)
const LARGE_INTEGER: i128 = 1 << 53;

/// Tag of the probe that empties an array the schema puts no `minItems` on.
const NO_MIN_ITEMS: &str = "no minItems";

fn integer_enum(node: &Value) -> Option<Vec<i128>> {
    let listed: Vec<i128> = node
        .get("enum")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_i64().map(i128::from))
        .collect();
    (!listed.is_empty()).then_some(listed)
}

fn has_range_constraint(node: &Value) -> bool {
    RANGE_KEYWORDS.iter().any(|key| node.get(key).is_some()) || integer_enum(node).is_some()
}

fn integer_bound(node: &Value, key: &str) -> Option<i128> {
    let bound = node.get(key)?;
    let exact = bound
        .as_i64()
        .map(i128::from)
        .or_else(|| bound.as_u64().map(i128::from));
    Some(exact.unwrap_or_else(|| panic!("`{key}` of an integer must be an integer: {bound}")))
}

fn integer_value(value: i128) -> Value {
    match u64::try_from(value) {
        Ok(unsigned) => json!(unsigned),
        Err(_) => json!(i64::try_from(value).expect("probe fits in i64")),
    }
}

/// Values on both sides of every limit the schema puts on `value` (a number or an
/// array), tagged with the keyword they test. A side without a limit is probed too
/// (`no minimum`, `no maximum`, `no minItems`), which is what notices a limit that is
/// missing from the schema. An array without `maxItems` is not probed with a long array:
/// repeating the sample item trips duplicate-entry rules in most lists.
fn range_probes(branch: &Value, value: &Value) -> Vec<(&'static str, Value)> {
    let mut probes = Vec::new();
    let types = type_names(branch);
    match value {
        Value::Number(_) if types.contains(&"integer") => {
            if let Some(listed) = integer_enum(branch) {
                for &allowed in &listed {
                    probes.push(("enum", integer_value(allowed)));
                    for neighbour in [allowed - 1, allowed + 1] {
                        if !listed.contains(&neighbour) {
                            probes.push(("enum", integer_value(neighbour)));
                        }
                    }
                }
                return probes;
            }
            let lower = integer_bound(branch, "minimum");
            let above = integer_bound(branch, "exclusiveMinimum");
            if let Some(min) = lower {
                probes.push(("minimum", integer_value(min)));
                probes.push(("minimum", integer_value(min - 1)));
            }
            if let Some(limit) = above {
                probes.push(("exclusiveMinimum", integer_value(limit)));
                probes.push(("exclusiveMinimum", integer_value(limit + 1)));
            }
            if lower.is_none() && above.is_none() {
                probes.push(("no minimum", json!(-1)));
            }
            match integer_bound(branch, "maximum") {
                Some(max) => {
                    probes.push(("maximum", integer_value(max)));
                    // Beyond 2^53 the next integer is not exactly representable.
                    if max < LARGE_INTEGER {
                        probes.push(("maximum", integer_value(max + 1)));
                    }
                }
                None => probes.push(("no maximum", integer_value(LARGE_INTEGER))),
            }
        }
        Value::Number(_) if types.contains(&"number") => {
            let bound = |key: &str| branch.get(key).and_then(Value::as_f64);
            let nudge = |x: f64| (x.abs() * 1e-6).max(1e-9);
            if let Some(min) = bound("minimum") {
                probes.push(("minimum", json!(min)));
                probes.push(("minimum", json!(min - nudge(min))));
            }
            if let Some(limit) = bound("exclusiveMinimum") {
                probes.push(("exclusiveMinimum", json!(limit)));
                probes.push(("exclusiveMinimum", json!(limit + nudge(limit))));
            }
            if bound("minimum").is_none() && bound("exclusiveMinimum").is_none() {
                probes.push(("no minimum", json!(-1.0)));
            }
            match bound("maximum") {
                Some(max) => {
                    probes.push(("maximum", json!(max)));
                    probes.push(("maximum", json!(max + nudge(max))));
                }
                None => probes.push(("no maximum", json!(1e300))),
            }
        }
        Value::Array(items) => {
            // `count` copies of the sample item; numbers are made strictly increasing
            // because `metrics.latency_buckets` requires that.
            let repeated = |count: u64| {
                let item = items.first().expect("sample array has an item");
                Value::Array(
                    (1..=count)
                        .map(|nth| match item.as_f64().filter(|_| item.is_f64()) {
                            Some(number) => json!(number * nth as f64),
                            None => item.clone(),
                        })
                        .collect(),
                )
            };
            match branch.get("minItems").and_then(Value::as_u64) {
                Some(min) => {
                    probes.push(("minItems", repeated(min)));
                    if min > 0 {
                        probes.push(("minItems", repeated(min - 1)));
                    }
                }
                None => probes.push((NO_MIN_ITEMS, json!([]))),
            }
            if let Some(max) = branch.get("maxItems").and_then(Value::as_u64) {
                probes.push(("maxItems", repeated(max)));
                probes.push(("maxItems", repeated(max + 1)));
            }
        }
        _ => {}
    }
    probes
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
        let wrapper = ["$ref", "anyOf"]
            .into_iter()
            .find(|key| node.get(key).is_some());
        for key in node.as_object().expect("schema node").keys() {
            if !SUPPORTED_KEYWORDS.contains(&key.as_str()) {
                errors.push(format!("{path}: unsupported keyword '{key}'"));
            }
            if let Some(wrapper) = wrapper.filter(|w| w != key) {
                if !ANNOTATION_KEYWORDS.contains(&key.as_str()) {
                    errors.push(format!(
                        "{path}: '{key}' next to `{wrapper}` is ignored by the evaluator; only \
                         {ANNOTATION_KEYWORDS:?} may sit next to `{wrapper}`"
                    ));
                }
            }
        }
        if let Some(format) = node.get("format") {
            if !format
                .as_str()
                .is_some_and(|f| SUPPORTED_FORMATS.contains(&f))
            {
                errors.push(format!(
                    "{path}: unsupported format {format} (supported: {SUPPORTED_FORMATS:?})"
                ));
            }
        }
        for (name, prop) in node
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let described = prop.get("description").and_then(Value::as_str);
            if described.is_none_or(|text| text.trim().is_empty()) {
                errors.push(format!(
                    "{path}/properties/{name}: property needs a non-empty `description`"
                ));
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

    // Arrays of structs are always instantiated above (so that the defaults inside their
    // items get compared), which means their own `default` is never looked at. Compare it
    // here by leaving out one such array at a time.
    let mut sites = Vec::new();
    collect_sites(&schema, &schema, &deepest, "", (false, false), &mut sites);
    let mut arrays_checked = 0;
    for site in &sites {
        let optional_struct_array = site.is_property
            && !site.is_required
            && site.value.is_array()
            && is_structural(&schema, site.node);
        if !optional_struct_array {
            continue;
        }
        arrays_checked += 1;
        let here = format!("config{}", site.pointer);
        let (parent, key) = site.pointer.rsplit_once('/').expect("property pointer");
        let mut without = deepest.clone();
        let owner = without.pointer_mut(parent).and_then(Value::as_object_mut);
        owner.expect("parent of an array property").remove(key);
        let serialized = deserialize(&without, &format!("instance without {here}"));
        let actual = serialized.pointer(&site.pointer).unwrap_or(&Value::Null);
        match site.node.get("default") {
            None => errors.insert(format!(
                "{here}: optional property declares no `default` (serde produces {actual})"
            )),
            Some(declared) if !same_value(site.node, declared, actual) => errors.insert(format!(
                "{here}: schema default is {declared} but serde produces {actual}"
            )),
            Some(_) => false,
        };
    }
    assert!(
        arrays_checked >= 8,
        "expected to compare the defaults of the arrays of structs, found {arrays_checked}"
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

/// A string enum whose field is a plain `String` in the config struct: the allowed values
/// are enforced by `src/config/validate.rs`, so it is checked against validation instead of
/// serde.
struct ValidatedEnum {
    /// Pointer of the field in the fully populated sample.
    pointer: &'static str,
    /// Minimal valid YAML config with a `{value}` placeholder for the field.
    template: &'static str,
    /// Every value axle accepts. The schema enum must list exactly these, so a value dropped
    /// from the schema is noticed too.
    accepted: &'static [&'static str],
    /// Values close to the allowed ones that axle must reject and the schema must not list.
    /// They are what notices a validation rule that got looser than the schema.
    near_misses: &'static [&'static str],
}

const VALIDATED_ENUMS: &[ValidatedEnum] = &[ValidatedEnum {
    pointer: "/endpoints/0/redirect/scheme",
    template: "endpoints:\n  - path: \"/old\"\n    redirect:\n      scheme: \"{value}\"\n",
    accepted: &["http", "https"],
    near_misses: &["HTTP", "ws", "ftp"],
}];

/// Each string `enum` must list exactly the variants serde accepts. The variant list is
/// read back from serde's own "unknown variant" error for a value that cannot exist.
#[test]
fn schema_enums_match_serde_variants() {
    const PROBE: &str = "__schema_probe__";
    let schema = load_schema();
    let full = sample(&schema, &schema, Mode::Full);
    // Every probe below changes one value of this instance. If it does not load to begin
    // with, say so once instead of reporting every enum as broken.
    deserialize(&full, "fully populated instance");
    let mut enums = Vec::new();
    collect_enums(&schema, &schema, &full, "", &mut enums);
    assert!(
        enums.len() > 10,
        "expected to find the config enums, found {}",
        enums.len()
    );

    let mut errors = Vec::new();
    for entry in VALIDATED_ENUMS {
        if !enums.iter().any(|(pointer, _)| pointer == entry.pointer) {
            errors.push(format!(
                "{}: listed in VALIDATED_ENUMS but the schema declares no string enum there \
                 (restore the `enum` or remove the stale entry)",
                entry.pointer
            ));
        }
    }
    for (pointer, declared) in enums {
        if let Some(entry) = VALIDATED_ENUMS.iter().find(|e| e.pointer == pointer) {
            let load = |value: &str| {
                let yaml = entry.template.replace("{value}", value);
                GatewayConfig::from_yaml_str_with_env(&yaml, |_| None)
            };
            let accepted: BTreeSet<String> = entry.accepted.iter().map(|v| v.to_string()).collect();
            if accepted != declared {
                errors.push(format!(
                    "{pointer}: schema enum is {declared:?} but VALIDATED_ENUMS says axle \
                     accepts {accepted:?}"
                ));
            }
            for value in accepted.union(&declared) {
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
            for near_miss in entry.near_misses {
                if declared.contains(*near_miss) {
                    errors.push(format!(
                        "{pointer}: schema enum lists '{near_miss}', which VALIDATED_ENUMS \
                         expects to be rejected"
                    ));
                }
                if load(near_miss).is_ok() {
                    errors.push(format!(
                        "{pointer}: validation accepts '{near_miss}', which is outside the \
                         schema enum {declared:?}"
                    ));
                }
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

/// Probes on which the schema and axle disagree by design. Each entry is (pointer suffix,
/// keyword probed, probed value as JSON, reason). An entry that no longer describes a real
/// disagreement fails the test, so the table cannot go stale.
const RANGE_EXCEPTIONS: &[(&str, &str, &str, &str)] = &[(
    "/rate_limit/per_second",
    "minimum",
    "0.0",
    "0 is the serde default and is what a `disabled: true` block carries, so the schema \
     has to allow it; axle rejects 0 only while the limiter is enabled (a cross-field \
     rule, stated in the description)",
)];

/// Every `minimum`, `maximum`, `exclusiveMinimum`, integer `enum`, `minItems`, and
/// `maxItems` in the schema must sit exactly where axle draws the line: the values on both
/// sides of each limit are loaded and validated by axle itself.
#[test]
fn schema_ranges_match_axle_validation() {
    let schema = load_schema();
    let base = probe_base(&schema);
    let mut sites = Vec::new();
    collect_sites(&schema, &schema, &base, "", (false, false), &mut sites);

    let mut errors = Vec::new();
    let mut nodes_checked = BTreeSet::new();
    let mut probes_run = 0;
    let mut exceptions_seen = BTreeSet::new();
    for site in &sites {
        let probes = range_probes(site.branch, site.value);
        if probes.is_empty() {
            continue;
        }
        let ground = ProbeGround::new(&schema, &base, site);
        // Emptying an array is the one probe that also works on a field axle already
        // complains about: the sample array is not empty, so no error line about an empty
        // array can be there yet. The sample items of many lists are invalid on their own
        // (`x` is not a CIDR, a curve, a PEM block, ...), so this keeps those lists covered.
        let blocked = ground.field_already_in_error();
        if let Some(problem) = &blocked {
            if probes.iter().any(|(keyword, _)| *keyword != NO_MIN_ITEMS) {
                errors.push(problem.clone());
                continue;
            }
        }
        nodes_checked.insert(node_id(site.branch));
        for (keyword, value) in probes {
            probes_run += 1;
            let outcome = ground.try_value(&value);
            let exception = RANGE_EXCEPTIONS
                .iter()
                .position(|(suffix, key, probed, _)| {
                    let probed: Value = serde_json::from_str(probed).expect("exception value");
                    site.pointer.ends_with(suffix) && *key == keyword && probed == value
                });
            let what = format!("{} ({keyword} probe {value})", site.pointer);
            let verdict = |accepts: bool, problems: &[String]| match accepts {
                true => "accepts it".to_string(),
                false => format!("rejects it [{}]", problems.join("; ")),
            };
            match (outcome.agrees(), exception) {
                (true, None) => {}
                (false, Some(index)) => {
                    exceptions_seen.insert(index);
                }
                (true, Some(index)) => errors.push(format!(
                    "{what}: listed in RANGE_EXCEPTIONS ('{}') but the schema and axle now \
                     agree; remove the entry",
                    RANGE_EXCEPTIONS[index].3
                )),
                (false, None) => errors.push(format!(
                    "{what}: the schema {} but axle {}",
                    verdict(outcome.schema_accepts(), &outcome.schema_errors),
                    verdict(outcome.axle_accepts(), &outcome.axle_errors),
                )),
            }
        }
    }

    for (index, (suffix, keyword, probed, _)) in RANGE_EXCEPTIONS.iter().enumerate() {
        if !exceptions_seen.contains(&index) {
            errors.push(format!(
                "RANGE_EXCEPTIONS entry ({suffix}, {keyword}, {probed}) matched no probe"
            ));
        }
    }
    // Every schema node that carries a limit must have been probed through at least one
    // place in the instance.
    let mut constrained_checked = 0;
    walk_schema(&schema, "#", &mut |node, path| {
        if has_range_constraint(node) {
            if nodes_checked.contains(&node_id(node)) {
                constrained_checked += 1;
            } else {
                errors.push(format!(
                    "{path}: has a range, integer enum, or item count that no probe reached"
                ));
            }
        }
    });
    assert_no_errors(errors, "schema ranges differ from what axle accepts");
    assert!(
        constrained_checked >= 50 && probes_run >= 300,
        "expected to probe the limits of the whole schema, but only {constrained_checked} \
         schema nodes with a range, integer enum, or item count were checked by \
         {probes_run} probes"
    );
}

/// A duration that axle rejects when it is `0s` must say "greater than 0" in its
/// description, and a duration that may be zero must not.
#[test]
fn schema_zero_duration_rule_matches_axle_validation() {
    const PHRASE: &str = "greater than 0";
    let is_duration =
        |node: &Value| node.get("format").and_then(Value::as_str) == Some("axle-duration");
    let schema = load_schema();
    let base = probe_base(&schema);
    let mut sites = Vec::new();
    collect_sites(&schema, &schema, &base, "", (false, false), &mut sites);

    let mut errors = Vec::new();
    let mut nodes_checked = BTreeSet::new();
    for site in &sites {
        if !is_duration(site.branch) || !site.value.is_string() {
            continue;
        }
        let ground = ProbeGround::new(&schema, &base, site);
        if let Some(problem) = ground.field_already_in_error() {
            errors.push(problem);
            continue;
        }
        nodes_checked.insert(node_id(site.branch));
        let outcome = ground.try_value(&json!("0s"));
        let description = [site.node, site.branch]
            .into_iter()
            .find_map(|node| node.get("description").and_then(Value::as_str))
            .unwrap_or_default();
        match (outcome.axle_accepts(), description.contains(PHRASE)) {
            (false, false) => errors.push(format!(
                "{}: axle rejects \"0s\" [{}] but the description does not say \
                 \"Must be {PHRASE}.\"",
                site.pointer,
                outcome.axle_errors.join("; ")
            )),
            (true, true) => errors.push(format!(
                "{}: the description says \"{PHRASE}\" but axle accepts \"0s\"",
                site.pointer
            )),
            _ => {}
        }
    }

    let mut durations_checked = 0;
    walk_schema(&schema, "#", &mut |node, path| {
        if is_duration(node) {
            if nodes_checked.contains(&node_id(node)) {
                durations_checked += 1;
            } else {
                errors.push(format!("{path}: duration that no probe reached"));
            }
        }
    });
    assert_no_errors(
        errors,
        "duration descriptions differ from the zero-duration rule axle enforces",
    );
    assert!(
        durations_checked >= 30,
        "expected to probe the durations of the whole schema, checked {durations_checked}"
    );
}

/// A property accepts `null` in the schema exactly when serde accepts `null` for the field
/// (a property without `type` and `anyOf` is free-form and therefore accepts it).
#[test]
fn schema_nullability_matches_serde() {
    let schema = load_schema();
    let full = sample(&schema, &schema, Mode::Full);
    deserialize(&full, "fully populated instance");
    let mut sites = Vec::new();
    collect_sites(&schema, &schema, &full, "", (false, false), &mut sites);

    let mut errors = Vec::new();
    let mut checked = 0;
    for site in sites.iter().filter(|site| site.is_property) {
        checked += 1;
        let mut probe = full.clone();
        *probe
            .pointer_mut(&site.pointer)
            .expect("property pointer resolves") = Value::Null;
        let serde_accepts = serde_json::from_value::<GatewayConfig>(probe).is_ok();
        let mut violations = Vec::new();
        validate(&schema, site.node, &Value::Null, "", &mut violations);
        match (violations.is_empty(), serde_accepts) {
            (true, false) => errors.push(format!(
                "{}: the schema allows null but the config does not load with null",
                site.pointer
            )),
            (false, true) => errors.push(format!(
                "{}: the config loads with null but the schema does not allow it",
                site.pointer
            )),
            _ => {}
        }
    }
    assert!(
        checked > 300,
        "expected to check every property of the fully populated instance, found {checked}"
    );
    assert_no_errors(errors, "schema nullability differs from the config structs");
}

/// Serde attributes inside `source` that make a config field invisible to this guard.
/// Fields are discovered through what `GatewayConfig` serializes to and what it accepts
/// under its own name, so a field left out of the output (`skip_serializing*`), accepted
/// under a second name (`alias`), or merged into its parent (`flatten`) would not be
/// compared with the schema at all.
fn hidden_field_attributes(source: &str) -> Vec<String> {
    const HIDING: &[&str] = &[
        "skip_serializing",
        "skip_serializing_if",
        "alias",
        "flatten",
    ];
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // Comments may talk about these attributes freely.
    let code: String = source
        .lines()
        .map(|line| match line.trim_start().starts_with("//") {
            true => "\n".to_string(),
            false => format!("{line}\n"),
        })
        .collect();
    let mut found = Vec::new();
    for (start, _) in code.match_indices("serde(") {
        if code[..start].chars().next_back().is_some_and(is_word) {
            continue;
        }
        let mut depth = 0usize;
        let mut end = code.len();
        for (offset, c) in code[start..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' if depth == 1 => {
                    end = start + offset + 1;
                    break;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
        let attribute = &code[start..end];
        // Only attribute names count, not the contents of string literals.
        let names: String = attribute
            .split('"')
            .step_by(2)
            .collect::<Vec<_>>()
            .join(" ");
        if names
            .split(|c: char| !is_word(c))
            .any(|word| HIDING.contains(&word))
        {
            let line = code[..start].lines().count().max(1);
            let compact = attribute.split_whitespace().collect::<Vec<_>>().join(" ");
            found.push(format!("line {line}: {compact}"));
        }
    }
    found
}

#[test]
fn config_structs_use_no_serde_attribute_that_hides_fields() {
    // The scanner itself: it must flag each attribute, also when spread over lines or
    // wrapped in `cfg_attr`, and must not flag look-alikes.
    for hiding in [
        "#[serde(skip_serializing)]",
        "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        "#[serde(alias = \"old_name\")]",
        "#[serde(\n    default,\n    alias = \"old_name\"\n)]",
        "#[serde(flatten)]",
        "#[cfg_attr(test, serde(flatten))]",
    ] {
        assert_eq!(hidden_field_attributes(hiding).len(), 1, "{hiding}");
    }
    for harmless in [
        "#[serde(skip)]",
        "#[serde(default = \"default_alias\")]",
        "#[serde(rename = \"flatten\")]",
        "/// An alias for `server.http3`; see serde(flatten) and skip_serializing_if.",
        "let alias = values.into_iter().flatten();",
    ] {
        assert_eq!(hidden_field_attributes(harmless).len(), 0, "{harmless}");
    }

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/config/mod.rs");
    let source =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        source.contains("pub struct GatewayConfig"),
        "{} no longer defines the config structs; point this test at the file that does",
        path.display()
    );
    let found = hidden_field_attributes(&source);
    assert!(
        found.is_empty(),
        "src/config/mod.rs uses serde attributes that hide a field from the schema guard in \
         this file. The guard finds fields through what `GatewayConfig` serializes to and \
         accepts under its own name, so it cannot see a field that is skipped when \
         serializing, accepted under an `alias`, or flattened into its parent. Either drop \
         the attribute, or teach this file about the field first (add it to the schema and \
         extend the checks to cover it) and only then relax this test:\n  {}",
        found.join("\n  ")
    );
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
    // Same YAML options as the real loader (`GatewayConfig::from_yaml_str_with_env`).
    let mut options = serde_saphyr::Options::default();
    options.strict_booleans = true;
    let document: Value =
        serde_saphyr::from_str_with_options(&interpolate_env_with(&raw, lookup), options)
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
    // (what is wrong, where the error must be reported, document)
    let cases = [
        (
            "unknown property",
            "server.listen_addr",
            json!({ "server": { "listen_addr": "0.0.0.0:80" } }),
        ),
        (
            "wrong type",
            "server.tcp_nodelay",
            json!({ "server": { "tcp_nodelay": "yes" } }),
        ),
        (
            "value outside enum",
            "logging.format",
            json!({ "logging": { "format": "xml" } }),
        ),
        (
            "number outside range",
            "tracing.sample_ratio",
            json!({ "tracing": { "sample_ratio": 1.5 } }),
        ),
        (
            "malformed duration",
            "server.timeout",
            json!({ "server": { "timeout": "3 parsecs" } }),
        ),
        (
            "missing required property",
            "endpoints[0].path",
            json!({ "endpoints": [{ "method": "GET" }] }),
        ),
        (
            "bad status code",
            "server.https_redirect.status_code",
            json!({ "server": { "https_redirect": { "status_code": 200 } } }),
        ),
        (
            "bad weighted host",
            "endpoints[0].backends[0].hosts[0]",
            json!({ "endpoints": [{ "path": "/", "backends": [{ "hosts": [{ "weight": 2 }] }] }] }),
        ),
    ];
    for (name, location, document) in cases {
        let mut errors = Vec::new();
        validate(&schema, &schema, &document, "doc", &mut errors);
        assert!(
            !errors.is_empty(),
            "schema must reject a document with a {name}: {document}"
        );
        let expected = format!("doc.{location}:");
        assert!(
            errors.iter().any(|error| error.starts_with(&expected)),
            "a {name} must be reported at {location}, got: {errors:?}"
        );
    }
}
