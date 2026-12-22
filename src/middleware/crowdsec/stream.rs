use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct StreamDecision {
    #[serde(default)]
    pub(super) id: i64,
    #[serde(default, rename = "type")]
    pub(super) decision_type: String,
    #[serde(default)]
    pub(super) scope: String,
    #[serde(default)]
    pub(super) value: String,
    #[serde(default)]
    pub(super) duration: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct StreamResponse {
    #[serde(default)]
    pub(super) deleted: Option<Vec<StreamDecision>>,
    #[serde(default)]
    pub(super) new: Option<Vec<StreamDecision>>,
}

#[derive(Debug, Clone, Copy)]
struct StreamEntry {
    id: i64,
    action: DecisionAction,
    expires_at: Instant,
}

const STREAM_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct StreamDecisionStore {
    exact_ips: HashMap<IpAddr, SmallVec<[StreamEntry; 1]>>,
    v4_ranges: BTreeMap<u8, HashMap<u32, SmallVec<[StreamEntry; 1]>>>,
    v6_ranges: BTreeMap<u8, HashMap<u128, SmallVec<[StreamEntry; 1]>>>,
    total_entries: usize,
    last_prune: Option<Instant>,
}

enum StreamTarget {
    Ip(IpAddr),
    V4Net(u8, u32),
    V6Net(u8, u128),
}

fn canonicalize_stream_target(scope: &str, value: &str) -> Option<StreamTarget> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    if v.contains('/') || scope.eq_ignore_ascii_case("range") {
        let net = v.parse::<IpNet>().ok()?;
        let canonical_net = crate::util::canonicalize_ip_net(net);
        match canonical_net {
            IpNet::V4(v4) => {
                let p = v4.prefix_len();
                let mask = ipv4_prefix_mask(p);
                Some(StreamTarget::V4Net(p, u32::from(v4.network()) & mask))
            }
            IpNet::V6(v6) => {
                let p = v6.prefix_len();
                let mask = ipv6_prefix_mask(p);
                Some(StreamTarget::V6Net(p, u128::from(v6.network()) & mask))
            }
        }
    } else if scope.is_empty() || scope.eq_ignore_ascii_case("ip") {
        let ip = v.parse::<IpAddr>().ok()?;
        Some(StreamTarget::Ip(ip.to_canonical()))
    } else {
        None
    }
}

#[inline]
fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix_len)
    }
}

#[inline]
fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        !0u128
    } else {
        !0u128 << (128 - prefix_len)
    }
}

struct ParsedStreamDelta {
    deleted: Vec<(StreamTarget, i64, Option<DecisionAction>)>,
    added: Vec<(StreamTarget, StreamEntry)>,
}

fn parse_stream_delta(
    resp: StreamResponse,
    now: Instant,
    default_ttl: Duration,
) -> ParsedStreamDelta {
    let mut deleted = Vec::new();
    if let Some(del) = resp.deleted {
        deleted.reserve(del.len());
        for d in del {
            let Some(target) = canonicalize_stream_target(&d.scope, &d.value) else {
                continue;
            };
            let action_opt = parse_decision_action(&d.decision_type);
            deleted.push((target, d.id, action_opt));
        }
    }
    let mut added = Vec::new();
    if let Some(new_items) = resp.new {
        added.reserve(new_items.len());
        for d in new_items {
            let Some(action) = parse_decision_action(&d.decision_type) else {
                continue;
            };
            let Some(target) = canonicalize_stream_target(&d.scope, &d.value) else {
                continue;
            };
            let dur = if d.duration.trim().is_empty() {
                default_ttl
            } else {
                match parse_go_duration(&d.duration) {
                    Some(dur) if !dur.is_zero() => dur,
                    _ => continue,
                }
            };
            let Some(expires_at) = now.checked_add(dur) else {
                continue;
            };
            added.push((
                target,
                StreamEntry {
                    id: d.id,
                    action,
                    expires_at,
                },
            ));
        }
    }
    ParsedStreamDelta { deleted, added }
}

impl StreamDecisionStore {
    fn apply_parsed_delta(&mut self, delta: ParsedStreamDelta, is_startup: bool, now: Instant) {
        if is_startup {
            self.exact_ips.clear();
            self.v4_ranges.clear();
            self.v6_ranges.clear();
            self.total_entries = 0;
            self.last_prune = Some(now);
        } else if self.total_entries > 0
            && self
                .last_prune
                .is_none_or(|t| now.saturating_duration_since(t) >= STREAM_PRUNE_INTERVAL)
        {
            self.prune_expired(now);
            self.last_prune = Some(now);
        }

        for (target, id, action_opt) in delta.deleted {
            self.remove_entry(target, id, action_opt);
        }

        let mut pruned_once = false;
        for (target, entry) in delta.added {
            if self.total_entries >= MAX_STREAM_ENTRIES && !pruned_once {
                self.prune_expired(now);
                self.last_prune = Some(now);
                pruned_once = true;
            }
            self.insert_entry(target, entry);
        }
    }

    #[cfg(test)]
    pub(super) fn apply_delta(
        &mut self,
        resp: StreamResponse,
        is_startup: bool,
        now: Instant,
        default_ttl: Duration,
    ) {
        let delta = parse_stream_delta(resp, now, default_ttl);
        self.apply_parsed_delta(delta, is_startup, now);
    }

    fn insert_entry(&mut self, target: StreamTarget, entry: StreamEntry) {
        let upsert = |list: &mut SmallVec<[StreamEntry; 1]>, total: &mut usize| {
            if entry.id != 0 {
                if let Some(existing) = list.iter_mut().find(|e| e.id == entry.id) {
                    *existing = entry;
                    return;
                }
            } else if let Some(existing) = list
                .iter_mut()
                .find(|e| e.id == 0 && e.action == entry.action)
            {
                *existing = entry;
                return;
            }
            if *total >= MAX_STREAM_ENTRIES {
                return;
            }
            list.push(entry);
            *total += 1;
        };

        match target {
            StreamTarget::Ip(ip) => {
                if self.total_entries >= MAX_STREAM_ENTRIES && !self.exact_ips.contains_key(&ip) {
                    return;
                }
                let list = self.exact_ips.entry(ip).or_default();
                upsert(list, &mut self.total_entries);
            }
            StreamTarget::V4Net(prefix, net) => {
                let bucket = self.v4_ranges.entry(prefix).or_default();
                if self.total_entries >= MAX_STREAM_ENTRIES && !bucket.contains_key(&net) {
                    return;
                }
                let list = bucket.entry(net).or_default();
                upsert(list, &mut self.total_entries);
            }
            StreamTarget::V6Net(prefix, net) => {
                let bucket = self.v6_ranges.entry(prefix).or_default();
                if self.total_entries >= MAX_STREAM_ENTRIES && !bucket.contains_key(&net) {
                    return;
                }
                let list = bucket.entry(net).or_default();
                upsert(list, &mut self.total_entries);
            }
        }
    }

    fn remove_entry(&mut self, target: StreamTarget, id: i64, action: Option<DecisionAction>) {
        let remove_from = |list: &mut SmallVec<[StreamEntry; 1]>, total: &mut usize| {
            let before = list.len();
            if id != 0 {
                list.retain(|e| e.id != id);
            } else if let Some(act) = action {
                list.retain(|e| e.action != act);
            } else {
                list.clear();
            }
            let removed = before.saturating_sub(list.len());
            *total = total.saturating_sub(removed);
        };

        match target {
            StreamTarget::Ip(ip) => {
                let mut empty = false;
                if let Some(list) = self.exact_ips.get_mut(&ip) {
                    remove_from(list, &mut self.total_entries);
                    empty = list.is_empty();
                }
                if empty {
                    self.exact_ips.remove(&ip);
                }
            }
            StreamTarget::V4Net(prefix, net) => {
                remove_from_range_map(
                    &mut self.v4_ranges,
                    prefix,
                    net,
                    &mut self.total_entries,
                    remove_from,
                );
            }
            StreamTarget::V6Net(prefix, net) => {
                remove_from_range_map(
                    &mut self.v6_ranges,
                    prefix,
                    net,
                    &mut self.total_entries,
                    remove_from,
                );
            }
        }
    }

    pub(super) fn prune_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.exact_ips.retain(|_, list| {
            let before = list.len();
            list.retain(|e| now < e.expires_at);
            removed += before - list.len();
            !list.is_empty()
        });
        self.v4_ranges.retain(|_, bucket| {
            bucket.retain(|_, list| {
                let before = list.len();
                list.retain(|e| now < e.expires_at);
                removed += before - list.len();
                !list.is_empty()
            });
            !bucket.is_empty()
        });
        self.v6_ranges.retain(|_, bucket| {
            bucket.retain(|_, list| {
                let before = list.len();
                list.retain(|e| now < e.expires_at);
                removed += before - list.len();
                !list.is_empty()
            });
            !bucket.is_empty()
        });
        self.total_entries = self.total_entries.saturating_sub(removed);
    }

    pub(super) fn lookup(&self, ip: IpAddr, now: Instant) -> DecisionAction {
        let canonical = ip.to_canonical();
        let mut best = DecisionAction::Allow;

        if let Some(list) = self.exact_ips.get(&canonical) {
            for e in list {
                if now < e.expires_at {
                    best = best.merge(e.action);
                    if best == DecisionAction::Ban {
                        return DecisionAction::Ban;
                    }
                }
            }
        }

        match canonical {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                for (&prefix, bucket) in &self.v4_ranges {
                    let net = bits & ipv4_prefix_mask(prefix);
                    if let Some(list) = bucket.get(&net) {
                        for e in list {
                            if now < e.expires_at {
                                best = best.merge(e.action);
                                if best == DecisionAction::Ban {
                                    return DecisionAction::Ban;
                                }
                            }
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                for (&prefix, bucket) in &self.v6_ranges {
                    let net = bits & ipv6_prefix_mask(prefix);
                    if let Some(list) = bucket.get(&net) {
                        for e in list {
                            if now < e.expires_at {
                                best = best.merge(e.action);
                                if best == DecisionAction::Ban {
                                    return DecisionAction::Ban;
                                }
                            }
                        }
                    }
                }
            }
        }

        best
    }
}

pub(super) struct StreamPollerState {
    pub(super) lapi_base_url: String,
    pub(super) api_key: Arc<RwLock<HeaderValue>>,
    pub(super) key_file: Option<PathBuf>,
    pub(super) http_timeout: Duration,
    pub(super) update_interval: Duration,
    pub(super) default_ttl: Duration,
    pub(super) update_max_failure: i64,
    pub(super) client: UpstreamClient,
    pub(super) store: RwLock<StreamDecisionStore>,
    pub(super) startup_done: AtomicBool,
    pub(super) first_poll_tx: watch::Sender<bool>,
    pub(super) first_poll_rx: watch::Receiver<bool>,
    pub(super) consecutive_failures: AtomicU64,
    pub(super) started: AtomicBool,
    pub(super) pending_stop_rx: Mutex<Option<watch::Receiver<bool>>>,
}

impl StreamPollerState {
    pub(super) fn ensure_started(self: &Arc<Self>) {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if let Some(stop_rx) = self.pending_stop_rx.lock().take() {
                let state = Arc::clone(self);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(run_stream_poller(state, stop_rx));
                } else {
                    // Restore so an async caller can start it later.
                    *self.pending_stop_rx.lock() = Some(stop_rx);
                    self.started.store(false, Ordering::Release);
                }
            }
        }
    }

    async fn try_reload_key_file(&self) -> bool {
        try_reload_key_file_shared(&self.key_file, &self.api_key).await
    }

    pub(super) fn failure_policy_blocks(&self) -> bool {
        if self.update_max_failure < 0 {
            return false;
        }
        let fails = self.consecutive_failures.load(Ordering::Acquire);
        (fails as i64) > self.update_max_failure
    }
}

async fn run_stream_poller(state: Arc<StreamPollerState>, mut stop_rx: watch::Receiver<bool>) {
    let redacted_lapi = crate::config::redact_configured_url(&state.lapi_base_url);
    info!(
        lapi = %redacted_lapi,
        interval_secs = state.update_interval.as_secs(),
        "started CrowdSec stream mode decision poller"
    );

    let mut interval = tokio::time::interval(state.update_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *stop_rx.borrow() {
            debug!(lapi = %redacted_lapi, "stopping CrowdSec stream mode poller");
            break;
        }

        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    debug!(lapi = %redacted_lapi, "stopping CrowdSec stream mode poller");
                    break;
                }
            }
            _ = interval.tick() => {}
        }

        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    debug!(lapi = %redacted_lapi, "stopping CrowdSec stream mode poller");
                    break;
                }
            }
            _ = poll_stream_once(&state) => {
                let _ = state.first_poll_tx.send(true);
            }
        }
    }
}

async fn poll_stream_once(state: &StreamPollerState) {
    let is_startup = !state.startup_done.load(Ordering::Acquire);
    let uri_str = if is_startup {
        format!("{}/v1/decisions/stream?startup=true", state.lapi_base_url)
    } else {
        format!("{}/v1/decisions/stream", state.lapi_base_url)
    };
    let Ok(uri) = uri_str.parse::<http::Uri>() else {
        record_stream_failure(state, "invalid CrowdSec stream URI");
        return;
    };

    let deadline = tokio::time::Instant::now() + state.http_timeout;
    let mut retried_key = false;
    let resp = loop {
        let api_key = state.api_key.read().clone();
        let mut req = Request::new(UpstreamBody::empty());
        *req.method_mut() = Method::GET;
        *req.uri_mut() = uri.clone();
        req.headers_mut()
            .insert(HeaderName::from_static("x-api-key"), api_key);
        req.headers_mut().insert(
            USER_AGENT,
            HeaderValue::from_static("axle-crowdsec-bouncer/1.0"),
        );

        let resp = match tokio::time::timeout_at(deadline, state.client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                debug!(error = %e, "CrowdSec stream poll transport error");
                record_stream_failure(state, "CrowdSec stream transport error");
                return;
            }
            Err(_) => {
                debug!("CrowdSec stream poll timed out");
                record_stream_failure(state, "CrowdSec stream timeout");
                return;
            }
        };

        if matches!(
            resp.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) && !retried_key
            && state.try_reload_key_file().await
        {
            retried_key = true;
            continue;
        }
        break resp;
    };

    if resp.status() != StatusCode::OK {
        debug!(
            status = resp.status().as_u16(),
            "CrowdSec stream poll returned non-200 status"
        );
        record_stream_failure(state, "CrowdSec stream non-200 status");
        return;
    }

    let body_bytes = match tokio::time::timeout_at(
        deadline,
        crate::proxy::l7::aggregate::read_limited_body(resp.into_body(), MAX_STREAM_RESP_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        _ => {
            record_stream_failure(state, "failed to read CrowdSec stream body");
            return;
        }
    };

    // Offload up-to-32 MiB JSON deserialization + CIDR/duration parsing (and full startup store
    // construction) to `spawn_blocking` so Tokio async workers are never stalled.
    enum PreparedStreamUpdate {
        StartupStore(StreamDecisionStore),
        Delta(ParsedStreamDelta),
    }
    let default_ttl = state.default_ttl;
    let now = Instant::now();
    let prepared =
        match tokio::task::spawn_blocking(move || -> Result<PreparedStreamUpdate, String> {
            let trimmed = body_bytes.trim_ascii();
            let parsed: StreamResponse = if trimmed.is_empty() || trimmed == b"null" {
                StreamResponse {
                    deleted: None,
                    new: None,
                }
            } else {
                serde_json::from_slice(trimmed).map_err(|e| e.to_string())?
            };
            let delta = parse_stream_delta(parsed, now, default_ttl);
            if is_startup {
                let mut fresh = StreamDecisionStore::default();
                fresh.apply_parsed_delta(delta, true, now);
                Ok(PreparedStreamUpdate::StartupStore(fresh))
            } else {
                Ok(PreparedStreamUpdate::Delta(delta))
            }
        })
        .await
        {
            Ok(Ok(u)) => u,
            Ok(Err(e)) => {
                debug!(error = %e, "failed to parse CrowdSec stream JSON");
                record_stream_failure(state, "invalid CrowdSec stream JSON");
                return;
            }
            Err(e) => {
                debug!(error = %e, "CrowdSec stream parse task failed");
                record_stream_failure(state, "CrowdSec stream parse task failed");
                return;
            }
        };

    {
        let mut store = state.store.write();
        match prepared {
            PreparedStreamUpdate::StartupStore(fresh) => {
                *store = fresh;
            }
            PreparedStreamUpdate::Delta(delta) => {
                store.apply_parsed_delta(delta, false, now);
            }
        }
    }
    state.consecutive_failures.store(0, Ordering::Release);
    state.startup_done.store(true, Ordering::Release);
}

fn record_stream_failure(state: &StreamPollerState, reason: &str) {
    let fails = state.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
    warn!(
        reason,
        consecutive_failures = fails,
        update_max_failure = state.update_max_failure,
        "CrowdSec stream poll failed"
    );
}

fn remove_from_range_map<K: Eq + std::hash::Hash, V>(
    ranges: &mut BTreeMap<u8, HashMap<K, SmallVec<[V; 1]>>>,
    prefix: u8,
    net: K,
    total_entries: &mut usize,
    remove_from: impl FnOnce(&mut SmallVec<[V; 1]>, &mut usize),
) {
    let mut remove_bucket = false;
    if let Some(bucket) = ranges.get_mut(&prefix) {
        let mut empty = false;
        if let Some(list) = bucket.get_mut(&net) {
            remove_from(list, total_entries);
            empty = list.is_empty();
        }
        if empty {
            bucket.remove(&net);
        }
        remove_bucket = bucket.is_empty();
    }
    if remove_bucket {
        ranges.remove(&prefix);
    }
}

impl CompiledCrowdSec {
    pub(super) async fn check_stream(
        &self,
        client_ip: IpAddr,
        deadline: tokio::time::Instant,
    ) -> DecisionAction {
        let Some(ref st) = self.stream_state else {
            return DecisionAction::Ban;
        };
        st.ensure_started();

        // Wait once for the initial `startup=true` poll if it is still in-flight at boot.
        if !*st.first_poll_rx.borrow() {
            let mut rx = st.first_poll_rx.clone();
            if let Some(budget) = self.remaining_lapi_budget(deadline) {
                let _ = tokio::time::timeout(budget, rx.wait_for(|&done| done)).await;
            }
            if !*st.first_poll_rx.borrow() && self.update_max_failure == 0 {
                return DecisionAction::Ban;
            }
        }

        if st.failure_policy_blocks() {
            return DecisionAction::Ban;
        }

        let store = st.store.read();
        store.lookup(client_ip, Instant::now())
    }
}
