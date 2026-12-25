//! Writes what the leader has to say about objects into their status.
//!
//! Each write starts with the current object: other controllers write into the same lists, conditions
//! keep the time of their last change across leaders, and what is there already is not written again.

use crate::k8s::client::{KubeClient, KubeError, LiveObject};
use crate::k8s::leader::format_rfc3339_utc;
use crate::k8s::translator::{StatusPatch, TRANSITION_TIME_PLACEHOLDER};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use http::StatusCode;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher as _, RandomState};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::warn;

/// Objects written at the same time. The API server shares its capacity fairly between accounts and has
/// room for hundreds of requests, but each of these can have to read an object of more than 1 MiB.
const MAX_RUNNING: usize = 8;
/// The same for one namespace, so that others do not wait for slow ones.
const MAX_RUNNING_PER_NAMESPACE: usize = 4;
const FIRST_RETRY: Duration = Duration::from_secs(2);
const LAST_RETRY: Duration = Duration::from_secs(60);

pub(super) async fn run_status_worker(
    client: KubeClient,
    controller_name: String,
    mut status_rx: watch::Receiver<Arc<Vec<StatusPatch>>>,
    mut leader_rx: watch::Receiver<bool>,
    _keep_leader_tx: Option<watch::Sender<bool>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut queue = Queue::default();
    let mut running = FuturesUnordered::new();
    let mut is_leader = *leader_rx.borrow_and_update();
    // The API server asked for it.
    let mut paused_until: Option<Instant> = None;
    let mut pause = Duration::ZERO;

    loop {
        let now = Instant::now();
        paused_until = paused_until.filter(|until| now < *until);
        if is_leader && paused_until.is_none() {
            while running.len() < MAX_RUNNING {
                let Some(job) = queue.next(now) else {
                    break;
                };
                let (client, controller_name) = (&client, controller_name.as_str());
                running.push(async move {
                    let result = write_status(client, controller_name, &job.patch()).await;
                    (job, result)
                });
            }
        }
        let wake_at = match paused_until {
            Some(until) => Some(until),
            // Otherwise it goes on as soon as one of them has ended.
            None if running.len() < MAX_RUNNING => queue.next_retry(),
            None => None,
        };
        let wake = async {
            match wake_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = shutdown.changed() => return,
            changed = leader_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                is_leader = *leader_rx.borrow_and_update();
                // Another one can have written in the meantime, even if this is the leader again.
                running.clear();
                queue = Queue::default();
                if is_leader {
                    queue.want(Arc::clone(&status_rx.borrow_and_update()));
                }
            }
            changed = status_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                if is_leader {
                    queue.want(Arc::clone(&status_rx.borrow_and_update()));
                }
            }
            Some((job, result)) = running.next() => {
                if let Err(KubeError::Api { status: StatusCode::TOO_MANY_REQUESTS, .. }) = &result {
                    // Others that ran at the same time get the same answer.
                    if paused_until.is_none() {
                        pause = (pause * 2).clamp(Duration::from_secs(1), LAST_RETRY / 2);
                        paused_until = Some(Instant::now() + pause);
                    }
                } else if result.is_ok() {
                    pause = Duration::ZERO;
                }
                queue.finish(&job, result);
            }
            _ = wake => {}
        }
    }
}

/// What tells jobs apart, as hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    /// Of the path, which only one job at a time writes to.
    path: u64,
    /// Of the path and the UID, as an object that is created again starts without a status.
    object: u64,
    body: u64,
}

struct Job {
    patches: Arc<Vec<StatusPatch>>,
    index: usize,
    key: Key,
}

impl Job {
    fn patch(&self) -> StatusPatch {
        self.patches[self.index].clone()
    }

    fn namespace(&self) -> &str {
        self.patches[self.index].namespace()
    }
}

struct Failure {
    key: Key,
    pause: Duration,
    /// `None` once it is time to.
    retry_at: Option<Instant>,
}

/// What is left to write. Namespaces take turns, so that one with thousands of objects does not delay
/// the others.
#[derive(Default)]
struct Queue {
    wanted: Arc<Vec<StatusPatch>>,
    keys: Vec<Key>,
    /// Index of what is wanted for a path.
    by_path: HashMap<u64, usize>,
    /// Hash of the body by object, as there can be megabytes of them.
    written: HashMap<u64, u64>,
    waiting: HashMap<String, VecDeque<usize>>,
    /// The namespaces in `waiting`, the next one first.
    turns: VecDeque<String>,
    running: HashSet<u64>,
    running_in: HashMap<String, usize>,
    /// By path.
    failures: HashMap<u64, Failure>,
    hasher: RandomState,
}

impl Queue {
    fn want(&mut self, wanted: Arc<Vec<StatusPatch>>) {
        let key = |patch: &StatusPatch| Key {
            path: self.hasher.hash_one(&patch.status_path),
            object: self.hasher.hash_one((&patch.status_path, &patch.uid)),
            body: self.hasher.hash_one(&patch.body),
        };
        self.keys = wanted.iter().map(key).collect();
        self.wanted = wanted;
        let paths = self.keys.iter().enumerate();
        self.by_path = paths.map(|(index, key)| (key.path, index)).collect();
        let objects: HashSet<u64> = self.keys.iter().map(|key| key.object).collect();
        self.written.retain(|object, _| objects.contains(object));
        // A new body can be accepted.
        let keys = &self.keys;
        let by_path = &self.by_path;
        let is_wanted = |key: &Key| by_path.get(&key.path).is_some_and(|i| keys[*i] == *key);
        self.failures.retain(|_, failure| is_wanted(&failure.key));

        // Namespaces that waited keep their place.
        self.waiting.values_mut().for_each(VecDeque::clear);
        for index in 0..self.keys.len() {
            self.wait_for_turn(index);
        }
        self.waiting.retain(|_, indexes| !indexes.is_empty());
        let waiting = &self.waiting;
        self.turns
            .retain(|namespace| waiting.contains_key(namespace));
    }

    /// Queue a patch, unless there is nothing to do for it now.
    fn wait_for_turn(&mut self, index: usize) {
        let key = self.keys[index];
        let is_done = self.written.get(&key.object) == Some(&key.body);
        let failure = self.failures.get(&key.path);
        let has_to_pause = failure.is_some_and(|failure| failure.retry_at.is_some());
        if is_done || has_to_pause || self.running.contains(&key.path) {
            return;
        }
        let namespace = self.wanted[index].namespace();
        if let Some(waiting) = self.waiting.get_mut(namespace) {
            waiting.push_back(index);
        } else {
            let namespace = namespace.to_string();
            self.turns.push_back(namespace.clone());
            self.waiting.insert(namespace, VecDeque::from([index]));
        }
    }

    fn next_retry(&self) -> Option<Instant> {
        self.failures.values().filter_map(|f| f.retry_at).min()
    }

    fn next(&mut self, now: Instant) -> Option<Job> {
        let mut due = Vec::new();
        for (path, failure) in &mut self.failures {
            if failure.retry_at.is_some_and(|at| at <= now) {
                failure.retry_at = None;
                due.extend(self.by_path.get(path).copied());
            }
        }
        for index in due {
            self.wait_for_turn(index);
        }
        for _ in 0..self.turns.len() {
            let namespace = self.turns.pop_front()?;
            let running = self.running_in.get(&namespace).copied().unwrap_or(0);
            if running >= MAX_RUNNING_PER_NAMESPACE {
                self.turns.push_back(namespace);
                continue;
            }
            let waiting = self.waiting.get_mut(&namespace)?;
            let index = waiting.pop_front()?;
            if waiting.is_empty() {
                self.waiting.remove(&namespace);
            } else {
                self.turns.push_back(namespace.clone());
            }
            let key = self.keys[index];
            self.running.insert(key.path);
            *self.running_in.entry(namespace).or_default() += 1;
            let patches = Arc::clone(&self.wanted);
            return Some(Job {
                patches,
                index,
                key,
            });
        }
        None
    }

    fn finish(&mut self, job: &Job, result: Result<(), KubeError>) {
        let Key { path, object, body } = job.key;
        self.running.remove(&path);
        if let Some(running) = self.running_in.get_mut(job.namespace()) {
            *running -= 1;
            if *running == 0 {
                self.running_in.remove(job.namespace());
            }
        }
        let previous = self.failures.remove(&path);
        let status_path = &job.patches[job.index].status_path;
        match result {
            Ok(()) => {
                self.written.insert(object, body);
            }
            Err(KubeError::Api { status, message })
                if matches!(
                    status,
                    StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY
                ) =>
            {
                // Another attempt with the same body would fail as well.
                self.written.insert(object, body);
                warn!(
                    path = %status_path,
                    status = status.as_u16(),
                    message = %message,
                    "permanent error patching Kubernetes resource status; skipping retry until next reconcile"
                );
            }
            Err(err) => {
                let previous = previous.filter(|failure| failure.key == job.key);
                let pause = previous.map_or(FIRST_RETRY, |f| (f.pause * 2).min(LAST_RETRY));
                // Without permission, there can be thousands of them.
                const MAX_LOGGED: usize = 20;
                if self.failures.len() < MAX_LOGGED {
                    warn!(
                        path = %status_path,
                        error = %err,
                        backoff_secs = pause.as_secs(),
                        "failed to patch Kubernetes resource status; will retry with backoff"
                    );
                } else if self.failures.len() == MAX_LOGGED {
                    warn!("further statuses cannot be written either");
                }
                let failure = Failure {
                    key: job.key,
                    pause,
                    retry_at: Some(Instant::now() + pause),
                };
                self.failures.insert(path, failure);
            }
        }
        // Something else can be wanted by now.
        if let Some(index) = self.by_path.get(&path).copied() {
            if self.keys[index] != job.key {
                self.failures.remove(&path);
            }
            self.wait_for_turn(index);
        }
    }
}

/// Write the status of one object, unless it is up to date or the object is gone.
async fn write_status(
    client: &KubeClient,
    controller_name: &str,
    patch: &StatusPatch,
) -> Result<(), KubeError> {
    const ATTEMPTS: usize = 4;
    let mut result = Ok(());
    for _ in 0..ATTEMPTS {
        let Some(live) = client.find_live(&patch.status_path).await? else {
            return Ok(());
        };
        // Created again. The next reconcile tells what to write for it.
        let uids = patch.uid.as_ref().zip(live.metadata.uid.as_ref());
        if uids.is_some_and(|(wanted, live)| wanted != live) {
            return Ok(());
        }
        let Some(body) = status_to_write(&patch.body, &live, controller_name, SystemTime::now())
        else {
            return Ok(());
        };
        result = client.patch_status(&patch.status_path, &body).await;
        // Somebody else was faster, whose entries must not be lost.
        let is_conflict = matches!(
            result,
            Err(KubeError::Api {
                status: StatusCode::CONFLICT,
                ..
            })
        );
        if !is_conflict {
            break;
        }
    }
    result
}

/// Lists of the Gateway API to which each controller adds entries with its name.
const SHARED_LISTS: [&str; 2] = ["parents", "ancestors"];

/// The merge patch that brings the status of an object up to date, or `None` if it is. It only applies to
/// the version of the object that was read.
fn status_to_write(
    body: &str,
    live: &LiveObject,
    controller_name: &str,
    now: SystemTime,
) -> Option<Value> {
    let mut patch: Value = serde_json::from_str(body).ok()?;
    let status = patch.get_mut("status")?.as_object_mut()?;
    let times = transition_times(&live.status);
    let is_own = |entry: &Value| entry["controllerName"] == controller_name;
    let mut is_current = true;
    for (field, wanted) in status.iter_mut() {
        set_transition_times(field, wanted, &times, now);
        let known = live.status.get(field);
        let entries = match SHARED_LISTS.contains(&field.as_str()) {
            true => wanted.as_array_mut(),
            false => None,
        };
        let Some(entries) = entries else {
            is_current &= is_up_to_date(known, wanted);
            continue;
        };
        entries.retain(is_own);
        let known = known.and_then(Value::as_array);
        let known = known.map_or(&[][..], Vec::as_slice);
        is_current &= known.iter().filter(|e| is_own(e)).eq(entries.iter());
        let others = known.iter().filter(|e| !is_own(e)).cloned();
        entries.splice(..0, others);
    }
    if is_current {
        return None;
    }
    if let Some(version) = &live.metadata.resource_version {
        patch["metadata"] = serde_json::json!({ "resourceVersion": version });
    }
    Some(patch)
}

/// Whether a merge patch with this value would change nothing.
fn is_up_to_date(live: Option<&Value>, wanted: &Value) -> bool {
    match (live, wanted) {
        (None | Some(Value::Null), Value::Array(wanted)) => wanted.is_empty(),
        (live, Value::Object(wanted)) => wanted
            .iter()
            .all(|(field, value)| is_up_to_date(live.and_then(|live| live.get(field)), value)),
        (live, wanted) => live == Some(wanted),
    }
}

/// Status and `lastTransitionTime` of conditions, by what they are about.
type TransitionTimes = HashMap<String, (String, String)>;

fn transition_times(status: &Value) -> TransitionTimes {
    let mut times = TransitionTimes::new();
    for (field, value) in status.as_object().into_iter().flatten() {
        visit_conditions(field, &mut value.clone(), &mut |scope, condition| {
            let text = |field: &str| condition.get(field)?.as_str().map(str::to_string);
            let known = text("status").zip(text("lastTransitionTime"));
            times.extend(known.map(|known| (scope, known)));
        });
    }
    times
}

/// Replace the placeholders for the times of conditions: with the current time if their status changes,
/// and with that of the last change otherwise.
fn set_transition_times(field: &str, value: &mut Value, known: &TransitionTimes, now: SystemTime) {
    visit_conditions(field, value, &mut |scope, condition| {
        if condition.get("lastTransitionTime") == Some(&TRANSITION_TIME_PLACEHOLDER.into()) {
            let known = known.get(&scope);
            let known = known.filter(|(status, _)| condition["status"] == **status);
            let time = known.map(|(_, time)| time.clone());
            let time = time.unwrap_or_else(|| format_rfc3339_utc(now));
            condition.insert("lastTransitionTime".into(), time.into());
        }
    });
}

/// Calls `visit` for each condition in `value` with a text that tells which one it is, whatever the order
/// of the entries around it.
fn visit_conditions(
    scope: &str,
    value: &mut Value,
    visit: &mut impl FnMut(String, &mut serde_json::Map<String, Value>),
) {
    match value {
        Value::Object(fields) => {
            if let (Some(Value::String(kind)), true) =
                (fields.get("type"), fields.contains_key("status"))
            {
                visit(format!("{scope}/{kind}"), fields);
                return;
            }
            for (field, value) in fields {
                visit_conditions(&format!("{scope}/{field}"), value, visit);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                let id = entry_id(item).unwrap_or_else(|| index.to_string());
                visit_conditions(&format!("{scope}[{id}]"), item, visit);
            }
        }
        _ => {}
    }
}

/// What tells an entry of a list from the others: the name of a listener, or the parent of a route or
/// policy with the controller that wrote it. Conditions are told apart by their type.
fn entry_id(entry: &Value) -> Option<String> {
    if let Some(name) = entry["name"].as_str() {
        return Some(format!("name={name}"));
    }
    let parent = entry
        .get("parentRef")
        .or_else(|| entry.get("ancestorRef"))?;
    let text = |field: &str| parent[field].as_str().unwrap_or("");
    let port = parent["port"].as_u64().unwrap_or(0);
    Some(format!(
        "parent={}/{}/{}:{port}@{}",
        text("namespace"),
        text("name"),
        text("sectionName"),
        entry["controllerName"].as_str().unwrap_or("")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn patch(ns: &str, name: &str, uid: &str, text: &str) -> StatusPatch {
        StatusPatch {
            status_path: format!("/apis/g/v1/namespaces/{ns}/routes/{name}/status"),
            uid: Some(uid.into()),
            body: text.into(),
        }
    }

    fn many(ns: &str, count: usize) -> Vec<StatusPatch> {
        (0..count)
            .map(|i| patch(ns, &i.to_string(), "u", "{}"))
            .collect()
    }

    fn failed(status: StatusCode) -> Result<(), KubeError> {
        let message = String::new();
        Err(KubeError::Api { status, message })
    }

    #[test]
    fn namespaces_take_turns() {
        let now = Instant::now();
        let mut queue = Queue::default();
        let all = [many("busy", 1000), many("a", 1), many("b", 2)].concat();
        queue.want(Arc::new(all));
        let mut order = Vec::new();
        for _ in 0..8 {
            let job = queue.next(now).unwrap();
            order.push(job.namespace().to_string());
            queue.finish(&job, Ok(()));
        }
        assert_eq!(
            order,
            ["busy", "a", "b", "busy", "b", "busy", "busy", "busy"]
        );

        // The place in the order does not start again when something else is wanted.
        let mut queue = Queue::default();
        let namespaces: Vec<String> = (0..50).map(|i| format!("n{i:02}")).collect();
        let mut seen = HashSet::new();
        for round in 0..50 {
            let body = round.to_string();
            let wanted = namespaces.iter().map(|ns| patch(ns, "x", "u", &body));
            queue.want(Arc::new(wanted.collect()));
            let job = queue.next(now).unwrap();
            seen.insert(job.namespace().to_string());
            queue.finish(&job, Ok(()));
        }
        assert_eq!(seen.len(), 50);

        // One namespace does not get all places, however long its objects take.
        let mut queue = Queue::default();
        queue.want(Arc::new(many("busy", 1000)));
        let running: Vec<Job> = std::iter::from_fn(|| queue.next(now)).collect();
        assert_eq!(running.len(), MAX_RUNNING_PER_NAMESPACE);
        queue.want(Arc::new([many("busy", 1000), many("other", 1)].concat()));
        assert_eq!(queue.next(now).unwrap().namespace(), "other");
        assert!(queue.next(now).is_none());
        queue.finish(&running[0], Ok(()));
        assert_eq!(queue.next(now).unwrap().namespace(), "busy");
    }

    #[test]
    fn only_what_changed_is_written() {
        let now = Instant::now();
        let mut queue = Queue::default();
        let write = |queue: &mut Queue| {
            let job = queue.next(now)?;
            queue.finish(&job, Ok(()));
            Some(job.patch())
        };
        let first = patch("a", "x", "1", "first");
        queue.want(Arc::new(vec![first.clone()]));
        assert_eq!(write(&mut queue), Some(first.clone()));
        queue.want(Arc::new(vec![first.clone()]));
        assert_eq!(write(&mut queue), None);
        // The same content for an object that was created again.
        let again = patch("a", "x", "2", "first");
        queue.want(Arc::new(vec![again.clone()]));
        assert_eq!(write(&mut queue), Some(again.clone()));

        // What changes while it is written is written once more, but not at the same time.
        let second = patch("a", "x", "2", "second");
        queue.want(Arc::new(vec![second.clone()]));
        let job = queue.next(now).unwrap();
        let third = patch("a", "x", "2", "third");
        queue.want(Arc::new(vec![third.clone()]));
        assert!(queue.next(now).is_none());
        queue.finish(&job, Ok(()));
        assert_eq!(write(&mut queue), Some(third));
        assert_eq!(write(&mut queue), None);
    }

    #[test]
    fn failures_wait_longer_each_time_but_do_not_hold_up_others() {
        let mut now = Instant::now();
        let mut queue = Queue::default();
        let bad = patch("a", "bad", "1", "x");
        queue.want(Arc::new(vec![bad.clone(), patch("a", "good", "1", "x")]));
        for pause in [2, 4, 8, 16, 32, 60, 60] {
            let job = queue.next(now).unwrap();
            assert_eq!(job.patch(), bad);
            queue.finish(&job, failed(StatusCode::FORBIDDEN));
            if let Some(good) = queue.next(now) {
                queue.finish(&good, Ok(()));
            }
            assert!(queue.next(now).is_none());
            // The same list again does not change that.
            queue.want(Arc::clone(&queue.wanted));
            assert!(queue.next(now).is_none());
            let retry_at = queue.next_retry().unwrap();
            let left = retry_at - Instant::now();
            let pause = Duration::from_secs(pause);
            assert!(
                left <= pause && left > pause - Duration::from_secs(1),
                "{left:?}"
            );
            now = retry_at;
        }
        // Something else can be accepted.
        let better = patch("a", "bad", "1", "y");
        queue.want(Arc::new(vec![better.clone()]));
        let job = queue.next(Instant::now()).unwrap();
        assert_eq!(job.patch(), better);
        // This says that it is not.
        queue.finish(&job, failed(StatusCode::UNPROCESSABLE_ENTITY));
        assert!(queue.next(now).is_none() && queue.next_retry().is_none());
    }

    const OURS: &str = "axle.io/gateway-controller";

    fn entry(controller: &str, parent: Value, status: &str, time: &str) -> Value {
        json!({
            "parentRef": parent,
            "controllerName": controller,
            "conditions": [{ "type": "Accepted", "status": status, "lastTransitionTime": time }]
        })
    }

    fn live(status: Value) -> LiveObject {
        let metadata = json!({ "uid": "1", "resourceVersion": "7" });
        serde_json::from_value(json!({ "metadata": metadata, "spec": {}, "status": status }))
            .unwrap()
    }

    #[test]
    fn entries_and_times_of_the_current_object_stay() {
        const OLD: &str = "2026-01-02T03:04:05Z";
        let now = SystemTime::now();
        let new = format_rfc3339_utc(now);
        let placeholder = TRANSITION_TIME_PLACEHOLDER;
        let [on_80, on_443] = [80, 443].map(|port| json!({ "name": "gw", "port": port }));
        let other = entry(
            "example.com/other",
            json!({ "name": "theirs" }),
            "True",
            OLD,
        );
        let object = live(json!({ "parents": [
            entry(OURS, on_443.clone(), "True", OLD),
            other,
            entry(OURS, on_80.clone(), "True", OLD),
        ] }));
        let wanted = |statuses: [&str; 2]| {
            let outdated = entry("example.com/gone", json!({ "name": "x" }), "True", OLD);
            let own = [(&on_443, statuses[0]), (&on_80, statuses[1])];
            let own = own.map(|(parent, status)| entry(OURS, parent.clone(), status, placeholder));
            let parents: Vec<Value> = [outdated].into_iter().chain(own).collect();
            json!({ "status": { "parents": parents } }).to_string()
        };
        // Nothing changed, so a new leader has nothing to write.
        let same = wanted(["True", "True"]);
        assert_eq!(status_to_write(&same, &object, OURS, now), None);

        let patch = status_to_write(&wanted(["True", "False"]), &object, OURS, now).unwrap();
        assert_eq!(patch["metadata"], json!({ "resourceVersion": "7" }));
        let parents = json!([
            other,
            entry(OURS, on_443.clone(), "True", OLD),
            entry(OURS, on_80.clone(), "False", &new),
        ]);
        assert_eq!(patch["status"]["parents"], parents);

        // Those of ours are removed when none is left.
        let none = json!({ "status": { "parents": [] } }).to_string();
        let patch = status_to_write(&none, &object, OURS, now).unwrap();
        assert_eq!(patch["status"]["parents"], json!([other]));
        assert_eq!(status_to_write(&none, &live(Value::Null), OURS, now), None);
    }

    #[test]
    fn listeners_and_addresses_are_compared_as_a_whole() {
        let now = SystemTime::now();
        let status = |time: &str, address: &str| {
            let condition =
                |kind: &str| json!({ "type": kind, "status": "True", "lastTransitionTime": time });
            let listener =
                |name: &str| json!({ "name": name, "conditions": [condition("Accepted")] });
            json!({
                "addresses": [{ "value": address }],
                "conditions": [condition("Accepted"), condition("Programmed")],
                "listeners": [listener("a"), listener("b")]
            })
        };
        let wanted =
            |address| json!({ "status": status(TRANSITION_TIME_PLACEHOLDER, address) }).to_string();
        const OLD: &str = "2026-01-02T03:04:05Z";
        let object = live(status(OLD, "192.0.2.1"));
        assert_eq!(
            status_to_write(&wanted("192.0.2.1"), &object, OURS, now),
            None
        );
        let patch = status_to_write(&wanted("192.0.2.2"), &object, OURS, now).unwrap();
        assert_eq!(patch["status"], status(OLD, "192.0.2.2"));

        // The API server leaves out what is empty.
        let none = json!({ "status": { "loadBalancer": { "ingress": [] } } }).to_string();
        for status in [json!({}), json!({ "loadBalancer": {} })] {
            assert_eq!(status_to_write(&none, &live(status), OURS, now), None);
        }
        let known = live(json!({ "loadBalancer": { "ingress": [{ "ip": "192.0.2.1" }] } }));
        assert!(status_to_write(&none, &known, OURS, now).is_some());
    }
}
