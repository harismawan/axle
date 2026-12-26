//! Decoding of LIST pages and WATCH lines. The buffers can hold Secrets, so they are cleared when
//! dropped, and errors never quote the content.

use crate::k8s::limits::{content_hash, Footprint};
use crate::k8s::types::{
    entries, KubeList, KubeObject, KubeStatusObj, ListMeta, ObjectMeta, ResourceKey,
    TOO_MANY_ENTRIES, UNREADABLE,
};
use crate::util::zeroize_bytes;
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;

/// Response bytes, cleared when dropped and when they move to a larger allocation.
#[derive(Default)]
pub(super) struct ClearedBuf(Vec<u8>);

impl ClearedBuf {
    pub(super) fn extend(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut larger = Vec::with_capacity(needed.max(self.0.capacity() * 2));
            larger.extend_from_slice(&self.0);
            zeroize_bytes(&mut self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
    }
}

impl std::ops::Deref for ClearedBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ClearedBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Splits a WATCH stream into lines. Of a line longer than `max` only the start is kept.
pub(super) struct LineSplitter {
    max: usize,
    line: ClearedBuf,
    truncated: bool,
}

pub(super) struct WatchLine {
    pub(super) bytes: ClearedBuf,
    /// The rest of the line was discarded for its length.
    pub(super) truncated: bool,
}

impl LineSplitter {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            line: ClearedBuf::default(),
            truncated: false,
        }
    }

    /// Take bytes from the front of `chunk` up to the end of a line, if there is one.
    pub(super) fn next_line(&mut self, chunk: &mut &[u8]) -> Option<WatchLine> {
        let end = chunk.iter().position(|&b| b == b'\n');
        let part = &chunk[..end.unwrap_or(chunk.len())];
        let fits = part.len().min(self.max - self.line.len());
        self.line.extend(&part[..fits]);
        self.truncated |= fits < part.len();
        *chunk = &chunk[end.map_or(chunk.len(), |e| e + 1)..];
        end.map(|_| self.take())
    }

    /// What is left of a stream that ended without a newline.
    pub(super) fn take(&mut self) -> WatchLine {
        WatchLine {
            bytes: std::mem::take(&mut self.line),
            truncated: std::mem::take(&mut self.truncated),
        }
    }
}

/// An object reduced by [`KubeObject::bound`].
pub struct Decoded<T> {
    pub item: T,
    /// Taken out of the object, as it changes with every write.
    pub resource_version: Option<String>,
    pub footprint: Footprint,
}

impl<'de, T: KubeObject> Deserialize<'de> for Decoded<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        entries::start_object();
        let mut item = T::deserialize(deserializer)?;
        let resource_version = item.meta_mut().resource_version.take();
        let hash = content_hash(&item);
        match entries::object_is_over() {
            true => item.empty(TOO_MANY_ENTRIES),
            false => item.bound(),
        }
        let footprint = Footprint::of(&item, hash);
        Ok(Self {
            item,
            resource_version,
            footprint,
        })
    }
}

/// JSON of which only as much is kept as its memory may take, not counting the texts in it: each `{}` takes
/// hundreds of times its size.
pub(super) struct BoundedValue {
    pub(super) value: Value,
    /// Whether that is everything.
    pub(super) is_complete: bool,
}

impl Default for BoundedValue {
    fn default() -> Self {
        Self {
            value: Value::Null,
            is_complete: true,
        }
    }
}

impl BoundedValue {
    /// The largest status that the Gateway API allows takes 1.3 MiB, that of 64 listeners.
    const MAX_BYTES: usize = 2 * 1024 * 1024;
}

impl<'de> Deserialize<'de> for BoundedValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let left = Cell::new(Self::MAX_BYTES);
        let value = BoundedSeed(&left).deserialize(deserializer)?;
        let is_complete = left.get() > 0;
        Ok(Self { value, is_complete })
    }
}

/// Counts down until nothing is left. What is read then is left out.
struct BoundedSeed<'a>(&'a Cell<usize>);

impl BoundedSeed<'_> {
    /// A value in a list that grows, with the allocation of a text, and the same for a name.
    const ENTRY: usize = 64;
    /// A map has room for several fields at once.
    const MAP: usize = 640;

    fn take(&self, bytes: usize) {
        self.0.set(self.0.get().saturating_sub(bytes));
    }

    fn is_over(&self) -> bool {
        self.0.get() == 0
    }
}

impl<'de> DeserializeSeed<'de> for BoundedSeed<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.take(Self::ENTRY);
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedSeed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while !self.is_over() {
            let Some(item) = seq.next_element_seed(BoundedSeed(self.0))? else {
                return Ok(items.into());
            };
            // Not the part of one.
            if !self.is_over() {
                items.push(item);
            }
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(items.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.take(Self::MAP);
        let mut fields = serde_json::Map::new();
        while !self.is_over() {
            let Some(name) = map.next_key::<String>()? else {
                return Ok(fields.into());
            };
            self.take(Self::ENTRY);
            let value = map.next_value_seed(BoundedSeed(self.0))?;
            fields.insert(name, value);
        }
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(fields.into())
    }
}

/// What stands for an object that cannot be read, if something could be less protected without it.
pub(super) fn unreadable<T: KubeObject>(meta: ObjectMeta) -> Option<Decoded<T>> {
    if !T::PROTECTS || meta.name.is_none() {
        return None;
    }
    let mut item = T::default();
    *item.meta_mut() = meta;
    let resource_version = item.meta_mut().resource_version.take();
    item.empty(UNREADABLE);
    let footprint = Footprint::of(&item, content_hash(&item));
    Some(Decoded {
        item,
        resource_version,
        footprint,
    })
}

/// Position of an error, without the content that `serde_json` may quote.
fn describe(err: &serde_json::Error) -> String {
    format!(
        "{:?} error at line {} column {}",
        err.classify(),
        err.line(),
        err.column()
    )
}

pub(super) fn decode_page<T: KubeObject>(
    body: &[u8],
) -> Result<(ListMeta, Vec<Decoded<T>>), String> {
    let (list, is_over) = entries::limited(|| serde_json::from_slice(body));
    if is_over {
        return Err("has too many list entries".into());
    }
    let list: KubeList<Decoded<T>> = list.map_err(|e| describe(&e))?;
    Ok((list.metadata, list.items))
}

/// What can be told about a LIST page of one object that cannot be decoded as a whole: how to go on,
/// and which object it is.
///
/// In a body that was cut off, only built-in kinds have the metadata of the list first. The API server
/// does not accept custom resources of such a size.
pub(super) fn peek_page(body: &[u8]) -> (Option<ListMeta>, Option<ObjectMeta>) {
    (
        peek(body, &["metadata"]),
        peek(body, &["items", FIRST_ELEMENT, "metadata"]),
    )
}

pub(super) enum WatchEvent<T> {
    Apply(Decoded<T>),
    /// The object is gone, or its new version cannot be used for the given reason.
    Remove(ObjectMeta, Option<String>),
    Bookmark(Option<String>),
    Expired,
    Error(KubeStatusObj),
    Unknown(String),
    Malformed(String),
}

#[derive(Deserialize)]
struct EventObject<T> {
    object: T,
}

/// `complete` is false for a line that the end of the stream may have cut off.
pub(super) fn decode_event<T: KubeObject>(line: &WatchLine, complete: bool) -> WatchEvent<T> {
    #[derive(Deserialize)]
    struct OnlyMeta {
        metadata: ObjectMeta,
    }

    let bytes = line.bytes.trim_ascii();
    let Some(kind) = peek::<Cow<'_, str>>(bytes, &["type"]) else {
        return WatchEvent::Malformed("no event type".into());
    };
    let meta =
        |bytes| peek::<ObjectMeta>(bytes, &["object", "metadata"]).filter(|m| m.name.is_some());
    match kind.as_ref() {
        "DELETED" => match meta(bytes) {
            Some(meta) => WatchEvent::Remove(meta, None),
            None => WatchEvent::Malformed("deleted object without a name".into()),
        },
        "ADDED" | "MODIFIED" => {
            let reason = if line.truncated {
                "is too large".to_string()
            } else {
                let event =
                    entries::limited(|| serde_json::from_slice::<EventObject<Decoded<T>>>(bytes));
                match event.0 {
                    Ok(event) => return WatchEvent::Apply(event.object),
                    Err(e) => describe(&e),
                }
            };
            match meta(bytes).filter(|_| complete) {
                Some(meta) => WatchEvent::Remove(meta, Some(reason)),
                None => WatchEvent::Malformed(reason),
            }
        }
        "BOOKMARK" => WatchEvent::Bookmark(
            serde_json::from_slice::<EventObject<OnlyMeta>>(bytes)
                .ok()
                .and_then(|e| e.object.metadata.resource_version),
        ),
        "ERROR" => {
            let status = serde_json::from_slice::<EventObject<KubeStatusObj>>(bytes)
                .map(|e| e.object)
                .unwrap_or_default();
            if status.code == Some(410) || status.reason.as_deref() == Some("Expired") {
                WatchEvent::Expired
            } else {
                WatchEvent::Error(status)
            }
        }
        other => WatchEvent::Unknown(other.chars().take(64).collect()),
    }
}

pub(super) fn object_name(meta: &ObjectMeta) -> String {
    let ResourceKey { namespace, name } = ResourceKey::from_meta(meta);
    match namespace.is_empty() {
        true => name,
        false => format!("{namespace}/{name}"),
    }
}

/// Path segment for the first element of an array.
const FIRST_ELEMENT: &str = "[0]";

/// Read the value at `path` from JSON that may be cut off or malformed after it.
fn peek<'de, T: Deserialize<'de>>(json: &'de [u8], path: &[&str]) -> Option<T> {
    let mut found = None;
    let seed = Peek {
        path,
        found: &mut found,
        _de: PhantomData,
    };
    let _ = seed.deserialize(&mut serde_json::Deserializer::from_slice(json));
    found
}

struct Peek<'a, 'de, T> {
    path: &'a [&'a str],
    found: &'a mut Option<T>,
    _de: PhantomData<&'de ()>,
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for Peek<'_, 'de, T> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        match self.path.first() {
            None => {
                *self.found = Some(T::deserialize(d)?);
                Ok(())
            }
            Some(&FIRST_ELEMENT) => d.deserialize_seq(self),
            Some(_) => d.deserialize_map(self),
        }
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for Peek<'_, 'de, T> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Kubernetes object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            if key == self.path[0] {
                map.next_value_seed(Peek {
                    path: &self.path[1..],
                    found: self.found,
                    _de: PhantomData,
                })?;
                return Err(A::Error::custom("found"));
            }
            map.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        seq.next_element_seed(Peek {
            path: &self.path[1..],
            found: self.found,
            _de: PhantomData,
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::types::{Gateway, Ingress, Secret, Service};
    use crate::util::CLEARED_BYTES;

    fn line(text: &str, truncated: bool) -> WatchLine {
        let mut bytes = ClearedBuf::default();
        bytes.extend(text.as_bytes());
        WatchLine { bytes, truncated }
    }

    #[test]
    fn buffers_clear_every_allocation_they_used() {
        CLEARED_BYTES.set(0);
        let mut buf = ClearedBuf::default();
        for _ in 0..100 {
            buf.extend(&[b's'; 100]);
        }
        let while_growing = CLEARED_BYTES.get();
        assert!(while_growing > 0);
        drop(buf);
        assert_eq!(CLEARED_BYTES.get(), while_growing + 10_000);
    }

    #[test]
    fn lines_are_split_and_long_ones_cut_without_losing_the_next() {
        let mut splitter = LineSplitter::new(8);
        let mut lines = Vec::new();
        for mut chunk in [&b"ab"[..], b"c\nlong li", b"ne of text\nxy\n", b"rest"] {
            while let Some(l) = splitter.next_line(&mut chunk) {
                lines.push((String::from_utf8(l.bytes.to_vec()).unwrap(), l.truncated));
            }
        }
        assert_eq!(
            lines,
            [
                ("abc".into(), false),
                ("long lin".into(), true),
                ("xy".into(), false)
            ]
        );
        assert_eq!(&splitter.take().bytes[..], b"rest");
    }

    #[test]
    fn a_cut_off_page_still_tells_how_to_go_on() {
        let body = r#"{"kind":"SecretList","metadata":{"resourceVersion":"7","continue":"tok"},"items":[{"metadata":{"name":"big","namespace":"a"},"data":{"tls.crt":"AAAA"#;
        let (list, object) = peek_page(body.as_bytes());
        assert_eq!(list.unwrap().r#continue.as_deref(), Some("tok"));
        assert_eq!(object_name(&object.unwrap()), "a/big");
        assert!(peek_page(b"{\"kind\":\"SecretList\",\"meta").0.is_none());
    }

    #[test]
    fn an_unusable_version_of_an_object_removes_it() {
        let cut = line(
            r#"{"type":"MODIFIED","object":{"metadata":{"name":"s","namespace":"a","resourceVersion":"9"},"data":{"tls.crt":"AA"#,
            true,
        );
        let WatchEvent::Remove(meta, Some(reason)) = decode_event::<Secret>(&cut, true) else {
            panic!("expected a removal");
        };
        assert_eq!(meta.resource_version.as_deref(), Some("9"));
        assert_eq!(reason, "is too large");

        let bad = r#"{"type":"ADDED","object":{"metadata":{"name":"s","namespace":"a"},"data":"cGFzc3dvcmQ="}}"#;
        let WatchEvent::Remove(_, Some(reason)) = decode_event::<Secret>(&line(bad, false), true)
        else {
            panic!("expected a removal");
        };
        assert!(!reason.contains("cGFzc3dvcmQ"), "{reason}");
        assert!(matches!(
            decode_event::<Secret>(&line(bad, false), false),
            WatchEvent::Malformed(_)
        ));
    }

    #[test]
    fn events_are_told_apart() {
        let decode = |text: &str| decode_event::<Service>(&line(text, false), true);
        assert!(matches!(
            decode(r#"{"type":"ADDED","object":{"metadata":{"name":"s"}}}"#),
            WatchEvent::Apply(d) if d.item.metadata.name.as_deref() == Some("s") && d.footprint.bytes > 512
        ));
        assert!(matches!(
            decode(r#"{"object":{"metadata":{"name":"s"}},"type":"DELETED"}"#),
            WatchEvent::Remove(_, None)
        ));
        assert!(matches!(
            decode(r#"{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"5"}}}"#),
            WatchEvent::Bookmark(Some(rv)) if rv == "5"
        ));
        assert!(matches!(
            decode(r#"{"type":"ERROR","object":{"code":410,"reason":"Gone"}}"#),
            WatchEvent::Expired
        ));
        assert!(matches!(
            decode(r#"{"type":"ERROR","object":{"code":500}}"#),
            WatchEvent::Error(s) if s.code == Some(500)
        ));
        assert!(matches!(decode("{"), WatchEvent::Malformed(_)));
    }

    #[test]
    fn what_cannot_be_read_is_only_kept_if_it_can_protect_something() {
        let meta = ObjectMeta {
            name: Some("x".into()),
            ..Default::default()
        };
        let gateway = unreadable::<Gateway>(meta.clone()).unwrap().item;
        assert!(gateway.is_unknown());
        assert!(unreadable::<Service>(meta).is_none());
        assert!(unreadable::<Gateway>(ObjectMeta::default()).is_none());
    }

    #[test]
    fn lists_with_too_many_entries_are_not_collected() {
        let ingress = |entries: usize| {
            let tls = vec!["{}"; entries].join(",");
            format!(r#"{{"metadata":{{"name":"i"}},"spec":{{"tls":[{tls}]}}}}"#)
        };
        let page = |items: &[String]| format!(r#"{{"items":[{}]}}"#, items.join(","));
        let decode = |body: &str| decode_page::<Ingress>(body.as_bytes()).map(|(_, items)| items);

        let items = decode(&page(&[ingress(100_000), ingress(1000)])).unwrap();
        assert_eq!(
            items[0].item.metadata.over_limit,
            Some("has more than 20000 list entries")
        );
        assert!(items[0].footprint.bytes < 3000, "charged for what is left");
        assert_eq!(items[1].item.metadata.over_limit, None);
        assert_eq!(items[1].item.spec.as_ref().unwrap().tls.len(), 1000);

        assert!(decode(&page(&vec![ingress(50_000); 10])).is_err());
        let one = line(
            &format!(r#"{{"type":"ADDED","object":{}}}"#, ingress(400_000)),
            false,
        );
        let WatchEvent::Apply(decoded) = decode_event::<Ingress>(&one, true) else {
            panic!("expected the object");
        };
        assert!(decoded.item.metadata.over_limit.is_some());
        // Outside of a response nothing is counted.
        let direct: Ingress = serde_json::from_str(&ingress(30_000)).unwrap();
        assert_eq!(direct.spec.unwrap().tls.len(), 30_000);
    }

    #[test]
    fn the_hash_tells_whether_an_object_changed() {
        let hash = |text: &str| {
            let WatchEvent::Apply(d) = decode_event::<Service>(&line(text, false), true) else {
                panic!("expected the object");
            };
            (d.footprint.hash, d.resource_version)
        };
        let event = |rv: u32, port: u32| {
            format!(
                r#"{{"type":"MODIFIED","object":{{"metadata":{{"name":"s","resourceVersion":"{rv}","labels":{{"x":"{rv}"}}}},"spec":{{"ports":[{{"port":{port}}}]}}}}}}"#
            )
        };
        let (first, rv) = hash(&event(1, 80));
        assert_eq!(rv.as_deref(), Some("1"));
        assert_eq!(hash(&event(2, 80)).0, first);
        assert_ne!(hash(&event(3, 81)).0, first);
    }
}
