use super::*;

/// Hosts of a backend with the schedule for their weights.
#[derive(Clone)]
pub(super) struct CompiledHosts {
    /// Empty if there are [`ManyHosts`] instead.
    hosts: Arc<[String]>,
    schedule: Option<Arc<WeightedSchedule>>,
    many: Option<Arc<ManyHosts>>,
}

/// A long list of hosts, which belongs to the configuration alone, so that requests that wait do not keep
/// the lists of all earlier ones.
pub(super) struct ManyHosts {
    all: std::sync::Weak<AllHosts>,
    /// For retries after the list was replaced.
    some: Box<[String]>,
}

struct AllHosts {
    hosts: Vec<String>,
    schedule: WeightedSchedule,
}

/// A list of hosts as the configuration keeps it.
#[derive(Clone)]
pub(super) struct KeptHosts {
    pub(super) list: CompiledHosts,
    _all: Option<Arc<AllHosts>>,
}

fn compile_hosts(hosts: &crate::config::HostList) -> (Vec<String>, WeightedSchedule) {
    let weights: Vec<u32> = hosts.iter().map(|h| h.weight().max(1)).collect();
    let urls = hosts.iter().map(|h| h.url().trim_end_matches('/'));
    let urls = urls.map(str::to_string).collect();
    (urls, WeightedSchedule::from_weights(&weights))
}

impl CompiledHosts {
    pub(super) fn compile(hosts: &crate::config::HostList) -> Self {
        let (hosts, schedule) = compile_hosts(hosts);
        Self {
            hosts: hosts.into(),
            schedule: match schedule {
                WeightedSchedule::Uniform => None,
                non_uniform => Some(Arc::new(non_uniform)),
            },
            many: None,
        }
    }
}

impl KeptHosts {
    /// Lists of up to `max_kept` hosts may stay with requests.
    pub(super) fn compile(hosts: &crate::config::HostList, max_kept: usize) -> Self {
        if hosts.len() <= max_kept {
            return Self {
                list: CompiledHosts::compile(hosts),
                _all: None,
            };
        }
        let (hosts, schedule) = compile_hosts(hosts);
        let some = hosts
            .iter()
            .step_by((hosts.len() / 32).max(1))
            .cloned()
            .collect();
        let all = Arc::new(AllHosts { hosts, schedule });
        let many = ManyHosts {
            all: Arc::downgrade(&all),
            some,
        };
        Self {
            list: CompiledHosts {
                hosts: Default::default(),
                schedule: None,
                many: Some(Arc::new(many)),
            },
            _all: Some(all),
        }
    }
}

pub struct CompiledBackend {
    /// Empty if there are `many_hosts` instead.
    pub hosts: Arc<[String]>,
    many_hosts: Option<Arc<ManyHosts>>,
    /// Pre-computed lock-free smooth weighted schedule (`None` when all host weights are equal).
    weighted_schedule: Option<Arc<WeightedSchedule>>,
    /// Pre-parsed URIs per host when `url_template` has no `{param}` segments (zero-alloc hot path).
    static_uris: Option<Vec<Uri>>,
    rr_counter: AtomicUsize,
    pub url_template: CompiledUrlTemplate,
    pub method_override: Option<Method>,
    pub timeout: Duration,
    pub group: Option<String>,
    pub target_path: Vec<String>,
    pub is_collection: bool,
    pub allow: Option<FieldTree>,
    pub deny: Option<FieldTree>,
    pub mapping: Vec<CompiledMapping>,
    pub extra_headers: Arc<[(HeaderName, HeaderValue)]>,
    pub add_headers: Arc<[(HeaderName, HeaderValue)]>,
    pub remove_request_headers: Arc<[HeaderName]>,
    pub on_error: ErrorStrategy,
    pub fallback: Option<serde_json::Value>,
    pub retries: u32,
    pub retry_backoff: Duration,
    pub retry_non_idempotent: bool,
    pub retry_on_status: Vec<u16>,
    pub retry_budget: Option<Arc<RetryBudget>>,
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    pub http2_only: bool,
    /// Optional per-backend custom TLS client (deduplicated at compile time across identical TLS configs,
    /// sharded per worker when `http2_only` is enabled).
    pub client: Option<Arc<ShardedUpstreamClient>>,
    /// Optional HTTP/1.1-only TLS client for WebSocket upgrades to HTTPS upstreams that advertise `h2`.
    pub ws_client: Option<Arc<ShardedUpstreamClient>>,
    /// HTTP/2-only client for gRPC health probes when `client` could negotiate HTTP/1.1.
    pub grpc_probe_client: Option<Arc<ShardedUpstreamClient>>,
    /// In place of `client` and `ws_client`, if requests must not keep them.
    clients_of_config: Option<Box<ClientsOfConfig>>,
    pub host_override: HostOverride,
    /// Optional dynamic/health-aware host pool (present when health_check, outlier_detection, or discovery is set).
    /// None on default static-host configs for zero hot-path overhead.
    pub health_pool: Option<Arc<HostHealthPool>>,
    /// Optional DNS discovery config (when set, `health_pool` is populated by background DNS refreshes).
    pub discovery: Option<DiscoveryConfig>,
    /// Precomputed cluster IDs for deferred sink attachment / EventBus registration after reload commit.
    pub(super) cluster_health_pool_id: Option<String>,
    pub(super) cluster_cb_id: Option<String>,
    /// Per-endpoint+backend sharded upstream call latency histogram.
    pub metrics: Arc<BackendMetrics>,
}

/// Clients that belong to the configuration alone. An endpoint with many upstreams or mirrors has one for
/// each of them, with its own list of authorities, and requests that wait would keep those of all replaced
/// configurations.
struct ClientsOfConfig {
    client: std::sync::Weak<ShardedUpstreamClient>,
    ws_client: Option<std::sync::Weak<ShardedUpstreamClient>>,
}

/// The configuration was replaced, and the client with it.
#[derive(Debug)]
pub struct ClientReplaced;

/// How requests are changed for a backend, without what depends on its hosts.
#[derive(Clone)]
pub(super) struct Rewrites {
    url_template: CompiledUrlTemplate,
    host_override: HostOverride,
}

impl Rewrites {
    pub(super) fn compile(cfg: &BackendConfig) -> Result<Self, ConfigError> {
        let replace_prefix = cfg.replace_prefix.as_ref();
        let url_template = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            cfg.url_pattern.as_deref(),
            cfg.strip_prefix.as_deref(),
            cfg.add_prefix.as_deref(),
            replace_prefix.map(|(m, r)| (m.as_str(), r.as_str())),
        );
        let host_override = if let Some(hh) = &cfg.host_header {
            let hv = HeaderValue::from_str(hh).map_err(|e| {
                ConfigError::Compile(format!("invalid backend host_header '{hh}': {e}"))
            })?;
            HostOverride::Fixed(hv)
        } else if cfg.preserve_host {
            HostOverride::Preserve
        } else {
            HostOverride::Default
        };
        Ok(Self {
            url_template,
            host_override,
        })
    }
}

#[derive(Debug)]
pub enum ResolveUriError {
    NoAvailableHosts,
    InvalidUri(http::uri::InvalidUri),
}

pub type ResolvedTarget = (Uri, Option<Arc<HostSlot>>, Option<HostInFlightGuard>);

/// Shared endpoint/server inputs for [`CompiledBackend::compile`].
pub struct BackendCompileCtx<'a> {
    pub default_timeout: Duration,
    pub server_cfg: &'a ServerConfig,
    pub ep_id: &'a EndpointId,
    pub ep_metrics_key: &'a Arc<str>,
    pub merged_ep_req_headers: &'a Arc<[(HeaderName, HeaderValue)]>,
    pub ep_add_req_headers: &'a Arc<[(HeaderName, HeaderValue)]>,
    pub ep_remove_req_headers: &'a Arc<[HeaderName]>,
    pub registry: &'a Metrics,
    /// For one of the upstreams of a split, with what all of them have in common. Its latency is not
    /// measured here, as it belongs to several endpoints.
    pub(super) split: Option<&'a Rewrites>,
    pub cluster: Option<&'a Arc<ClusterHandle>>,
}

/// Borrowed request routing inputs for pool & sticky-cookie URI resolution.
#[derive(Clone, Copy)]
pub struct UriResolveReq<'a> {
    pub start_idx: usize,
    pub attempt: u32,
    pub incoming_path: &'a str,
    pub params: &'a [(&'a str, &'a str)],
    pub extra_query: Option<&'a str>,
    pub avoid_slot: Option<&'a HostSlot>,
}

impl CompiledBackend {
    /// Select the effective HTTP client for this backend (per-backend custom TLS client,
    /// otherwise worker-sharded prior-knowledge HTTP/2 or default HTTP/1.1+HTTP/2 client).
    #[inline]
    pub(crate) fn select_client<'a>(
        &'a self,
        h1: &'a UpstreamClient,
        h2: &'a ShardedUpstreamClient,
    ) -> &'a UpstreamClient {
        match &self.client {
            Some(c) => c.get(),
            None if self.http2_only => h2.get(),
            None => h1,
        }
    }

    /// Select an HTTP/1.1-only upstream client for WebSocket `Upgrade` requests so HTTPS
    /// upstreams advertising `h2` ALPN cleanly negotiate HTTP/1.1.
    #[inline]
    pub(crate) fn select_ws_client<'a>(
        &'a self,
        h1_only: &'a UpstreamClient,
    ) -> &'a UpstreamClient {
        self.ws_client.as_deref().map_or(h1_only, |c| c.first())
    }

    /// The client for one request that must not keep those of others, or `None` if it is the one for all
    /// backends that [`Self::select_client`] and [`Self::select_ws_client`] tell.
    pub(crate) fn client_of_config(
        &self,
        is_ws: bool,
    ) -> Result<Option<UpstreamClient>, ClientReplaced> {
        let Some(clients) = &self.clients_of_config else {
            return Ok(None);
        };
        let ws_client = clients.ws_client.as_ref().filter(|_| is_ws);
        let client = ws_client.unwrap_or(&clients.client).upgrade();
        client
            .map(|client| Some(client.get().clone()))
            .ok_or(ClientReplaced)
    }

    pub fn compile(
        cfg: &BackendConfig,
        backend_slot: crate::metrics::BackendSlot,
        ctx: &BackendCompileCtx<'_>,
        carryover: &mut CarryoverState<'_>,
    ) -> Result<Self, ConfigError> {
        let default_timeout = ctx.default_timeout;
        let server_cfg = ctx.server_cfg;
        let ep_id = ctx.ep_id;
        let ep_metrics_key = ctx.ep_metrics_key;
        let merged_ep_req_headers = ctx.merged_ep_req_headers;
        let ep_add_req_headers = ctx.ep_add_req_headers;
        let ep_remove_req_headers = ctx.ep_remove_req_headers;
        let registry = ctx.registry;
        let cluster = ctx.cluster;
        let backend_idx = backend_slot.stable_index();
        let weights = || cfg.hosts.iter().map(|h| h.weight().max(1));
        let CompiledHosts {
            hosts,
            schedule: weighted_schedule,
            many: many_hosts,
        } = carryover.host_list(cfg);

        let method_override = match &cfg.method {
            Some(m) => Some(
                Method::from_bytes(m.to_uppercase().as_bytes())
                    .map_err(|e| ConfigError::Compile(format!("invalid backend method: {e}")))?,
            ),
            None => None,
        };

        // Pre-merge global -> endpoint `request_headers` -> backend `extra_headers` (backend wins)
        let extra_headers = if cfg.extra_headers.is_empty() {
            Arc::clone(merged_ep_req_headers)
        } else {
            let mut merged_req: HashMap<HeaderName, HeaderValue> =
                merged_ep_req_headers.iter().cloned().collect();
            insert_header_map(&mut merged_req, &cfg.extra_headers, "extra header")?;
            merged_req.into_iter().collect()
        };
        let add_headers = Arc::clone(ep_add_req_headers);

        // Pre-merge global + endpoint + backend `remove_request_headers` (deduplicated)
        let remove_request_headers = if cfg.remove_request_headers.is_empty() {
            Arc::clone(ep_remove_req_headers)
        } else {
            let mut names = ep_remove_req_headers.to_vec();
            extend_unique_header_names(
                &mut names,
                &cfg.remove_request_headers,
                "remove_request_headers",
            )?;
            names.into()
        };

        let target_path = cfg
            .target
            .as_deref()
            .map(|t| {
                t.split('.')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        let mut mapping: Vec<CompiledMapping> = cfg
            .mapping
            .iter()
            .map(|(k, v)| CompiledMapping {
                from: k.split('.').map(String::from).collect(),
                to: v.split('.').map(String::from).collect(),
            })
            .collect();
        // Deterministic ordering: deepest source paths first, then lexicographical
        mapping.sort_by(|a, b| {
            b.from
                .len()
                .cmp(&a.from.len())
                .then_with(|| a.from.cmp(&b.from))
        });

        // Defense-in-depth against SSRF / authority injection and empty host panics when
        // CompiledBackend is built programmatically (e.g. Kubernetes controller) without running
        // validate_config first.
        if hosts.is_empty() && many_hosts.is_none() && cfg.discovery.is_none() {
            return Err(ConfigError::Compile(
                "backend must configure either non-empty 'hosts' or 'discovery'".into(),
            ));
        }
        if let Some(p) = &cfg.url_pattern {
            if !p.starts_with('/') || p.contains('#') || p.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(ConfigError::Compile(format!(
                    "invalid backend url_pattern '{p}'"
                )));
            }
        }
        if let Some(sp) = &cfg.strip_prefix {
            if !crate::config::validate::is_valid_path_prefix(sp) {
                return Err(ConfigError::Compile(format!(
                    "invalid backend strip_prefix '{sp}'"
                )));
            }
        }
        if let Some(ap) = &cfg.add_prefix {
            if !crate::config::validate::is_valid_path_prefix(ap) {
                return Err(ConfigError::Compile(format!(
                    "invalid backend add_prefix '{ap}'"
                )));
            }
        }

        if let Some((mp, rp)) = &cfg.replace_prefix {
            if !crate::config::validate::is_valid_path_prefix(mp)
                || !crate::config::validate::is_valid_path_prefix(rp)
            {
                return Err(ConfigError::Compile(format!(
                    "invalid backend replace_prefix ('{mp}' -> '{rp}')"
                )));
            }
        }

        let Rewrites {
            url_template,
            host_override,
        } = match ctx.split {
            Some(rewrites) => rewrites.clone(),
            None => Rewrites::compile(cfg)?,
        };
        let static_uris = if !url_template.has_params() && cfg.max_kept_hosts.is_none() {
            let mut uris = Vec::with_capacity(hosts.len());
            for h in hosts.iter() {
                let rendered = url_template.render(h, &[], None);
                if let Ok(u) = rendered.parse::<Uri>() {
                    uris.push(u);
                } else {
                    uris.clear();
                    break;
                }
            }
            if uris.len() == hosts.len() {
                Some(uris)
            } else {
                None
            }
        } else {
            None
        };

        if cfg.http1_only && cfg.http2_only {
            return Err(ConfigError::Compile(
                "backend cannot set both 'http1_only' and 'http2_only'".into(),
            ));
        }

        let effective_tls = match (&cfg.tls, &cfg.discovery) {
            (Some(tls), Some(disc)) if disc.scheme.eq_ignore_ascii_case("https") => {
                let mut t = tls.clone();
                if !t.insecure_skip_verify && t.server_name.is_none() {
                    t.server_name = Some(disc.dns.clone());
                }
                Some(t)
            }
            (None, Some(disc)) if disc.scheme.eq_ignore_ascii_case("https") => {
                Some(BackendTlsConfig {
                    server_name: Some(disc.dns.clone()),
                    ..Default::default()
                })
            }
            (other, _) => other.clone(),
        };

        let has_transport_override = cfg.connect_timeout.is_some()
            || cfg.pool_max_idle_per_host.is_some()
            || cfg.pool_idle_timeout.is_some()
            || cfg.http2_keep_alive_interval.is_some()
            || cfg.http2_keep_alive_timeout.is_some();

        let (client, ws_client, grpc_probe_client) = if effective_tls.is_some()
            || has_transport_override
            || cfg.http1_only
        {
            let tls_cfg = effective_tls.unwrap_or_default();
            let mut effective_server_owned;
            let effective_server: &ServerConfig = if has_transport_override {
                effective_server_owned = server_cfg.clone();
                if let Some(d) = cfg.connect_timeout {
                    effective_server_owned.connect_timeout = Some(d);
                }
                if let Some(max_idle) = cfg.pool_max_idle_per_host {
                    effective_server_owned.pool_max_idle_per_host = max_idle;
                }
                if let Some(d) = cfg.pool_idle_timeout {
                    effective_server_owned.pool_idle_timeout = d;
                }
                if let Some(d) = cfg.http2_keep_alive_interval {
                    effective_server_owned.upstream_http2_keep_alive_interval = Some(d);
                }
                if let Some(d) = cfg.http2_keep_alive_timeout {
                    effective_server_owned.upstream_http2_keep_alive_timeout = d;
                }
                &effective_server_owned
            } else {
                server_cfg
            };
            let mode = if cfg.http2_only {
                UpstreamProtocolMode::Http2Only
            } else if cfg.http1_only {
                UpstreamProtocolMode::Http1Only
            } else {
                UpstreamProtocolMode::Auto
            };
            let key = CustomTlsClientKey::new(
                effective_server,
                &tls_cfg,
                mode,
                &mut carryover.file_stamps,
            );
            let built = reuse_or_init_dedup(
                key,
                carryover.prev.map(|p| &p.custom_tls_clients),
                &mut carryover.next.custom_tls_clients,
                carryover.resets,
                || format!("endpoint {ep_metrics_key} backend[{backend_idx}] upstream_tls_client"),
                || {
                    Ok(Arc::new(build_custom_sharded_upstream_client_with_mode(
                        effective_server,
                        &tls_cfg,
                        mode,
                    )?))
                },
            )?;
            let ws_built = if mode == UpstreamProtocolMode::Http1Only {
                Some(Arc::clone(&built))
            } else if !cfg.http2_only {
                let ws_key = CustomTlsClientKey::new(
                    effective_server,
                    &tls_cfg,
                    UpstreamProtocolMode::Http1Only,
                    &mut carryover.file_stamps,
                );
                Some(reuse_or_init_dedup(
                    ws_key,
                    carryover.prev.map(|p| &p.custom_tls_clients),
                    &mut carryover.next.custom_tls_clients,
                    carryover.resets,
                    || {
                        format!(
                            "endpoint {ep_metrics_key} backend[{backend_idx}] upstream_ws_tls_client"
                        )
                    },
                    || {
                        Ok(Arc::new(build_custom_sharded_upstream_client_with_mode(
                            effective_server,
                            &tls_cfg,
                            UpstreamProtocolMode::Http1Only,
                        )?))
                    },
                )?)
            } else {
                None
            };
            let probe_built = if mode != UpstreamProtocolMode::Http2Only
                && cfg
                    .health_check
                    .as_ref()
                    .is_some_and(|hc| hc.mode == crate::config::HealthCheckMode::Grpc)
            {
                let probe_key = CustomTlsClientKey::new(
                    effective_server,
                    &tls_cfg,
                    UpstreamProtocolMode::Http2Only,
                    &mut carryover.file_stamps,
                );
                Some(reuse_or_init_dedup(
                    probe_key,
                    carryover.prev.map(|p| &p.custom_tls_clients),
                    &mut carryover.next.custom_tls_clients,
                    carryover.resets,
                    || {
                        format!(
                            "endpoint {ep_metrics_key} backend[{backend_idx}] grpc_probe_client"
                        )
                    },
                    || {
                        Ok(Arc::new(build_custom_sharded_upstream_client_with_mode(
                            effective_server,
                            &tls_cfg,
                            UpstreamProtocolMode::Http2Only,
                        )?))
                    },
                )?)
            } else {
                None
            };
            (Some(built), ws_built, probe_built)
        } else {
            (None, None, None)
        };

        let is_one_of_many = ctx.split.is_some()
            || matches!(
                backend_slot,
                crate::metrics::BackendSlot::Mirror | crate::metrics::BackendSlot::ExtraMirror(_)
            );
        let (client, ws_client, clients_of_config) = match client {
            // The configuration keeps them to carry them over.
            Some(client) if is_one_of_many && cfg.max_kept_hosts.is_some() => {
                let clients = ClientsOfConfig {
                    client: Arc::downgrade(&client),
                    ws_client: ws_client.as_ref().map(Arc::downgrade),
                };
                (None, None, Some(Box::new(clients)))
            }
            client => (client, ws_client, None),
        };

        let (health_pool, cluster_health_pool_id) = if cfg.health_check.is_some()
            || cfg.outlier_detection.is_some()
            || cfg.discovery.is_some()
            || matches!(
                cfg.lb_strategy,
                LbStrategy::LeastConnections | LbStrategy::Hrw
            ) {
            let pool_id = (ep_id.clone(), backend_idx);
            let weights: Vec<u32> = weights().collect();
            let fp = HealthPoolFingerprint::from_backend(&hosts, &weights, cfg);
            let pool = reuse_or_init_fingerprinted(
                pool_id,
                fp,
                carryover.prev.map(|p| &p.health_pools),
                &mut carryover.next.health_pools,
                carryover.prev.is_some().then_some(&mut *carryover.resets),
                || format!("endpoint {ep_metrics_key} backend[{backend_idx}] health_pool"),
                || {
                    let slots: Vec<Arc<HostSlot>> = hosts
                        .iter()
                        .enumerate()
                        .map(|(i, h)| {
                            let uri = static_uris.as_ref().and_then(|u| u.get(i).cloned());
                            let w = weights.get(i).copied().unwrap_or(1);
                            let nth = if cfg.lb_strategy == LbStrategy::Hrw {
                                hosts[..i].iter().filter(|prev| *prev == h).count()
                            } else {
                                0
                            };
                            Arc::new(
                                HostSlot::with_weight(h.clone(), uri, w).with_duplicate_index(nth),
                            )
                        })
                        .collect();
                    Arc::new(HostHealthPool::with_strategy(
                        slots,
                        cfg.lb_strategy,
                        cfg.health_check.clone(),
                        cfg.outlier_detection.clone(),
                    ))
                },
            );
            let cluster_pool_id = cluster.filter(|h| h.cfg.health.enabled).map(|_| {
                cluster_health_pool_id(
                    &ep_id.0,
                    &ep_id.1,
                    &ep_id.2,
                    backend_idx,
                    &hosts,
                    cfg.discovery.as_ref(),
                )
            });
            (Some(pool), cluster_pool_id)
        } else {
            (None, None)
        };

        let (circuit_breaker, cluster_cb_id) = match cfg.circuit_breaker.as_ref() {
            Some(cb_cfg) => {
                let cb_id = (ep_id.clone(), backend_idx);
                let fp = CircuitBreakerFingerprint::from_backend(&hosts, cfg, cb_cfg);
                let cluster_cb_id = cluster.filter(|h| h.cfg.circuit_breaker.enabled).map(|_| {
                    let idx_bytes = (backend_idx as u64).to_be_bytes();
                    let fp_debug = format!("{fp:?}");
                    crate::cluster::id_hash_with_hosts(
                        &ep_id.0,
                        &[
                            ep_id.1.as_bytes(),
                            ep_id.2.as_bytes(),
                            &idx_bytes,
                            fp_debug.as_bytes(),
                        ],
                    )
                });
                let cb = reuse_or_init_fingerprinted(
                    cb_id,
                    fp,
                    carryover.prev.map(|p| &p.circuit_breakers),
                    &mut carryover.next.circuit_breakers,
                    carryover.prev.is_some().then_some(&mut *carryover.resets),
                    || format!("endpoint {ep_metrics_key} backend[{backend_idx}] circuit_breaker"),
                    || Arc::new(CircuitBreaker::from_config(cb_cfg)),
                );
                (Some(cb), cluster_cb_id)
            }
            None => (None, None),
        };

        let retry_budget = cfg.retry_budget.as_ref().map(|rb_cfg| {
            reuse_or_init_fingerprinted(
                (ep_id.clone(), backend_idx),
                rb_cfg.clone(),
                carryover.prev.map(|p| &p.retry_budgets),
                &mut carryover.next.retry_budgets,
                carryover.prev.is_some().then_some(&mut *carryover.resets),
                || format!("endpoint {ep_metrics_key} backend[{backend_idx}] retry_budget"),
                || Arc::new(RetryBudget::from_config(rb_cfg)),
            )
        });

        Ok(Self {
            hosts,
            many_hosts,
            weighted_schedule,
            static_uris,
            rr_counter: AtomicUsize::new(0),
            url_template,
            method_override,
            timeout: cfg.timeout.unwrap_or(default_timeout),
            group: cfg.group.clone(),
            target_path,
            is_collection: cfg.is_collection,
            allow: FieldTree::compile(&cfg.allow),
            deny: FieldTree::compile(&cfg.deny),
            mapping,
            extra_headers,
            add_headers,
            remove_request_headers,
            on_error: cfg.on_error,
            fallback: cfg.fallback.clone(),
            retries: cfg.retries,
            retry_backoff: cfg.retry_backoff,
            retry_non_idempotent: cfg.retry_non_idempotent,
            retry_on_status: cfg.retry_on_status.clone(),
            retry_budget,
            circuit_breaker,
            http2_only: cfg.http2_only,
            client,
            ws_client,
            grpc_probe_client,
            clients_of_config,
            host_override,
            health_pool,
            discovery: cfg.discovery.clone(),
            cluster_health_pool_id,
            cluster_cb_id,
            metrics: match ctx.split {
                Some(_) => registry.unlisted_backend(),
                None => registry.register_backend_slot(ep_metrics_key, backend_slot),
            },
        })
    }

    /// Returns `true` if this backend currently has at least one healthy, non-ejected host.
    #[inline]
    pub fn has_available_host(&self) -> bool {
        if let Some(pool) = &self.health_pool {
            pool.has_available_host()
        } else {
            !self.hosts.is_empty() || self.many_hosts.is_some()
        }
    }

    /// Returns `true` when this backend's circuit breaker is actively blocking new requests
    /// (open cooldown not yet elapsed or half-open probe already in flight).
    #[inline]
    pub fn is_circuit_open(&self) -> bool {
        self.circuit_breaker
            .as_ref()
            .is_some_and(|cb| cb.is_open_blocking())
    }

    /// Starting cursor for host selection: a stable client-IP hash for `hrw`, otherwise the next
    /// round-robin cursor.
    #[inline]
    pub fn start_index_for_client(&self, client_ip: std::net::IpAddr) -> usize {
        match &self.health_pool {
            Some(pool) if pool.lb_strategy == LbStrategy::Hrw => {
                crate::middleware::health::hrw_client_seed(client_ip)
            }
            _ => self.next_host_index(),
        }
    }

    /// Lock-free round-robin / weighted starting cursor.
    #[inline]
    pub fn next_host_index(&self) -> usize {
        if let Some(pool) = &self.health_pool {
            return pool.next_cursor();
        }
        match self.hosts.len() {
            1 => 0,
            0 if self.many_hosts.is_none() => 0,
            _ => self.rr_counter.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Pick host index for `(start_cursor, attempt)`:
    /// - `attempt == 0`: O(1) uniform modulo when weights are equal, or smooth weighted lookup.
    /// - `attempt > 0`: steps round-robin away from the failed primary host for failover.
    #[inline]
    pub fn host_index_for_attempt(&self, start_cursor: usize, attempt: u32) -> usize {
        let len = self.hosts.len();
        if len <= 1 {
            return 0;
        }
        let primary = match &self.weighted_schedule {
            None => start_cursor % len,
            Some(sched) => sched.pick(start_cursor, len),
        };
        if attempt == 0 {
            primary
        } else {
            (primary + attempt as usize) % len
        }
    }

    /// Resolve the upstream `http::Uri`, optional `HostSlot` (when health/outlier/discovery/least_connections
    /// is active), and optional `HostInFlightGuard` (only allocated when `lb_strategy == LeastConnections`).
    /// Uses pre-parsed `Uri` clone (zero String alloc / parse) when `url_pattern` has no path params
    /// and no extra query string is attached.
    #[inline]
    pub fn resolve_uri_with_slot(
        &self,
        start_idx: usize,
        attempt: u32,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
        avoid_slot: Option<&HostSlot>,
    ) -> Result<ResolvedTarget, ResolveUriError> {
        let Some(pool) = self.health_pool.as_ref() else {
            if self.hosts.is_empty() {
                return self.resolve_uri_from_many(
                    start_idx,
                    attempt,
                    incoming_path,
                    params,
                    extra_query,
                );
            }
            let idx = self.host_index_for_attempt(start_idx, attempt);
            let non_empty_query = extra_query.filter(|q| !q.is_empty());
            if non_empty_query.is_none() {
                if let Some(uris) = &self.static_uris {
                    let uri = uris.get(idx).ok_or(ResolveUriError::NoAvailableHosts)?;
                    return Ok((uri.clone(), None, None));
                }
            }
            let host = self
                .hosts
                .get(idx)
                .ok_or(ResolveUriError::NoAvailableHosts)?;
            let uri = self.build_uri_for_host(host, incoming_path, params, non_empty_query)?;
            return Ok((uri, None, None));
        };

        self.resolve_uri_from_pool(
            pool,
            &UriResolveReq {
                start_idx,
                attempt,
                incoming_path,
                params,
                extra_query,
                avoid_slot,
            },
        )
    }

    /// Resolve the upstream URI for a sticky-cookie route, returning `(ResolvedTarget, Option<host_idx>)`.
    /// - On `attempt == 0` with `pinned_idx == Some(p)`, routes directly to host `p` (honoring
    ///   health/outlier availability when `health_pool` is active, falling back to `start_idx` LB).
    /// - On `attempt > 0` without `health_pool`, steps round-robin away from `pinned_idx` so
    ///   retries never land back on the dead pinned host.
    #[cfg(feature = "pangolin")]
    pub fn resolve_uri_for_sticky(
        &self,
        pinned_idx: Option<usize>,
        req: &UriResolveReq<'_>,
    ) -> Result<(ResolvedTarget, Option<usize>), ResolveUriError> {
        let non_empty_query = req.extra_query.filter(|q| !q.is_empty());
        if let Some(pool) = &self.health_pool {
            if req.attempt == 0 {
                if let Some(p) = pinned_idx {
                    if let Some(target_host) = self.hosts.get(p) {
                        let snap = pool.hosts.load();
                        let now_ms = pool.now_ms();
                        if let Some(slot) = snap
                            .iter()
                            .find(|s| s.host == *target_host && s.is_available(now_ms))
                        {
                            let guard = pool.tracks_in_flight().then(|| slot.acquire_in_flight());
                            let uri = if non_empty_query.is_none() {
                                if let Some(u) = &slot.static_uri {
                                    u.clone()
                                } else {
                                    self.build_uri_for_host(
                                        &slot.host,
                                        req.incoming_path,
                                        req.params,
                                        None,
                                    )?
                                }
                            } else {
                                self.build_uri_for_host(
                                    &slot.host,
                                    req.incoming_path,
                                    req.params,
                                    non_empty_query,
                                )?
                            };
                            return Ok(((uri, Some(Arc::clone(slot)), guard), Some(p)));
                        }
                    }
                }
            }
            let resolved = self.resolve_uri_from_pool(pool, req)?;
            let selected_idx = resolved
                .1
                .as_deref()
                .and_then(|s| self.hosts.iter().position(|h| h == &s.host));
            return Ok((resolved, selected_idx));
        }

        let len = self.hosts.len();
        let idx = if len <= 1 {
            0
        } else if let Some(p) = pinned_idx.filter(|&p| p < len) {
            if req.attempt == 0 {
                p
            } else {
                (p + req.attempt as usize) % len
            }
        } else {
            self.host_index_for_attempt(req.start_idx, req.attempt)
        };
        if self.hosts.is_empty() {
            return Err(ResolveUriError::NoAvailableHosts);
        }
        if non_empty_query.is_none() {
            if let Some(uris) = &self.static_uris {
                let uri = uris.get(idx).ok_or(ResolveUriError::NoAvailableHosts)?;
                return Ok(((uri.clone(), None, None), Some(idx)));
            }
        }
        let host = self
            .hosts
            .get(idx)
            .ok_or(ResolveUriError::NoAvailableHosts)?;
        let uri = self.build_uri_for_host(host, req.incoming_path, req.params, non_empty_query)?;
        Ok(((uri, None, None), Some(idx)))
    }

    /// Assemble and parse the full upstream `Uri` via a stack `SmallStr<256>` (single allocation
    /// and single parse; zero-copy `Uri::try_from(String)` on spill). Rejects non-`'/'` passthrough
    /// paths to prevent authority injection.
    #[inline]
    fn build_uri_for_host(
        &self,
        base_host: &str,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> Result<Uri, ResolveUriError> {
        if self.url_template.segments.is_none() && !incoming_path.starts_with('/') {
            return Err(ResolveUriError::InvalidUri(
                http::uri::PathAndQuery::try_from("").unwrap_err(),
            ));
        }
        let mut buf = SmallStr::<256>::new();
        buf.push_str(base_host);
        self.url_template
            .render_path_and_query_into(incoming_path, params, extra_query, &mut buf);
        buf.into_uri().map_err(ResolveUriError::InvalidUri)
    }

    /// The same for a long list. A retry gets one of its addresses for later if the list was replaced.
    #[inline(never)]
    fn resolve_uri_from_many(
        &self,
        start_idx: usize,
        attempt: u32,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> Result<ResolvedTarget, ResolveUriError> {
        let many = self.many_hosts.as_deref();
        let many = many.ok_or(ResolveUriError::NoAvailableHosts)?;
        let all = many.all.upgrade();
        let (hosts, primary) = match &all {
            Some(all) => (
                &all.hosts[..],
                all.schedule.pick(start_idx, all.hosts.len()),
            ),
            None => (&many.some[..], start_idx),
        };
        let host = &hosts[primary.wrapping_add(attempt as usize) % hosts.len()];
        let query = extra_query.filter(|q| !q.is_empty());
        let uri = self.build_uri_for_host(host, incoming_path, params, query)?;
        Ok((uri, None, None))
    }

    #[inline(never)]
    fn resolve_uri_from_pool(
        &self,
        pool: &HostHealthPool,
        req: &UriResolveReq<'_>,
    ) -> Result<ResolvedTarget, ResolveUriError> {
        let Some(slot) = pool.select_host_avoiding(req.start_idx, req.attempt, req.avoid_slot)
        else {
            return Err(ResolveUriError::NoAvailableHosts);
        };
        let guard = if pool.tracks_in_flight() {
            Some(slot.acquire_in_flight())
        } else {
            None
        };
        let non_empty_query = req.extra_query.filter(|q| !q.is_empty());
        if non_empty_query.is_none() {
            if let Some(uri) = &slot.static_uri {
                return Ok((uri.clone(), Some(slot), guard));
            }
        }
        let uri =
            self.build_uri_for_host(&slot.host, req.incoming_path, req.params, non_empty_query)?;
        Ok((uri, Some(slot), guard))
    }

    /// Returns `true` if `name` is configured to be stripped from incoming client headers for this backend.
    #[inline]
    pub fn removes_request_header(&self, name: &HeaderName) -> bool {
        !self.remove_request_headers.is_empty()
            && self.remove_request_headers.iter().any(|h| h == name)
    }

    #[inline]
    pub fn record_passive_outcome(&self, slot: Option<&HostSlot>, failed: bool) {
        if let (Some(pool), Some(s)) = (&self.health_pool, slot) {
            pool.record_passive_outcome(s, failed);
        }
    }

    /// Whether this backend requires JSON parsing & transformation (vs raw JSON bytes pass-through).
    #[inline]
    pub fn needs_json_transform(&self) -> bool {
        !self.target_path.is_empty()
            || self.is_collection
            || self.allow.is_some()
            || self.deny.is_some()
            || !self.mapping.is_empty()
            || self.group.is_some()
    }

    /// Whether a request method is eligible for automatic retries on this backend.
    #[inline]
    pub fn can_retry_method(&self, method: &Method) -> bool {
        if self.retries == 0 {
            return false;
        }
        if self.retry_non_idempotent {
            return true;
        }
        matches!(
            *method,
            Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS
        )
    }

    /// Whether an upstream HTTP status code is eligible for retry on this backend.
    /// Defaults to 5xx excluding non-transient `501 Not Implemented` and `505 HTTP Version Not Supported`.
    #[inline]
    pub fn should_retry_status(&self, status: StatusCode) -> bool {
        if self.retry_on_status.is_empty() {
            status.is_server_error()
                && status != StatusCode::NOT_IMPLEMENTED
                && status != StatusCode::HTTP_VERSION_NOT_SUPPORTED
        } else {
            self.retry_on_status.contains(&status.as_u16())
        }
    }
}
