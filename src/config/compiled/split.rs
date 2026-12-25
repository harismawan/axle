use super::backend::Rewrites;
use super::*;
use crate::config::{SplitConfig, SplitTarget};

/// Upstreams that share requests by weight, compiled once for all endpoints with the same ones.
pub(super) struct CompiledSplit {
    schedule: WeightedSchedule,
    counter: AtomicUsize,
    parts: Box<[SplitPart]>,
}

/// One of the upstreams of an [`EndpointSplit`].
pub enum SplitPart {
    Backend(Box<CompiledBackend>),
    /// The answer in place of an upstream that is not available.
    Status(StatusCode),
}

impl CompiledSplit {
    fn compile(
        cfg: &SplitConfig,
        ctx: &BackendCompileCtx<'_>,
        carryover: &mut CarryoverState<'_>,
    ) -> Result<Self, ConfigError> {
        let rewrites = Rewrites::compile(&cfg.base)?;
        let ctx = BackendCompileCtx {
            split: Some(&rewrites),
            ..*ctx
        };
        let mut parts = Vec::with_capacity(cfg.parts.len());
        for (_, target) in &cfg.parts {
            parts.push(match target {
                SplitTarget::Hosts {
                    hosts,
                    http2_only,
                    tls,
                } => {
                    let backend = cfg.backend(hosts, *http2_only, tls.as_deref());
                    let slot = crate::metrics::BackendSlot::Primary(0);
                    let backend = CompiledBackend::compile(&backend, slot, &ctx, carryover)?;
                    SplitPart::Backend(Box::new(backend))
                }
                SplitTarget::Status(code) => {
                    SplitPart::Status(StatusCode::from_u16(*code).map_err(|_| {
                        ConfigError::Compile(format!("invalid status {code} of an upstream"))
                    })?)
                }
            });
        }
        if parts.is_empty() {
            return Err(ConfigError::Compile("a split needs an upstream".into()));
        }
        let weights: Vec<u32> = cfg.parts.iter().map(|(weight, _)| *weight).collect();
        Ok(Self {
            schedule: WeightedSchedule::from_weights(&weights),
            counter: AtomicUsize::new(0),
            parts: parts.into(),
        })
    }
}

/// The upstreams of an endpoint, and what it measures for all of them together.
pub struct EndpointSplit {
    split: Arc<CompiledSplit>,
    pub metrics: Arc<BackendMetrics>,
}

impl EndpointSplit {
    pub(super) fn compile(
        cfg: &Arc<SplitConfig>,
        ctx: &BackendCompileCtx<'_>,
        carryover: &mut CarryoverState<'_>,
    ) -> Result<Self, ConfigError> {
        let id = Arc::as_ptr(cfg) as usize;
        let split = match carryover.splits.get(&id) {
            Some(split) => Arc::clone(split),
            None => {
                let split = Arc::new(CompiledSplit::compile(cfg, ctx, carryover)?);
                carryover.splits.insert(id, Arc::clone(&split));
                split
            }
        };
        let slot = crate::metrics::BackendSlot::Primary(0);
        Ok(Self {
            split,
            metrics: ctx.registry.register_backend_slot(ctx.ep_metrics_key, slot),
        })
    }

    /// The upstream for the next request.
    pub fn next(&self) -> &SplitPart {
        let CompiledSplit {
            schedule,
            counter,
            parts,
        } = &*self.split;
        &parts[schedule.pick(counter.fetch_add(1, Ordering::Relaxed), parts.len())]
    }
}
