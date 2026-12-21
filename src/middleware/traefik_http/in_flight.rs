//! Native Traefik `inFlightReq` HTTP middleware with bounded sharded per-key concurrency
//! tracking and RAII Drop guards so permits never leak on panic, cancel, or client disconnect.

use super::{parse_safe_header_name, CompiledIpStrategy};
use crate::pangolin::traefik_types::TraefikInFlightReq;
use http::header::{HeaderMap, HeaderName};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const NUM_SHARDS: usize = 64;
const MAX_KEYS_PER_SHARD: usize = 1024; // 65,536 active distinct keys max across all shards

#[derive(Debug, Clone)]
enum KeyExtractor {
    Global,
    Ip(CompiledIpStrategy),
    Header(HeaderName),
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InFlightKey {
    Global,
    Ip(IpAddr),
    Hash([u8; 16]),
}

impl InFlightKey {
    #[inline]
    fn from_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self::Hash(out)
    }

    #[inline]
    fn shard_index(&self) -> usize {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.hash(&mut hasher);
        (hasher.finish() as usize) & (NUM_SHARDS - 1)
    }
}

pub struct CompiledInFlightReq {
    amount: usize,
    extractor: KeyExtractor,
    global_count: AtomicUsize,
    shards: Vec<Mutex<HashMap<InFlightKey, usize>>>,
}

impl std::fmt::Debug for CompiledInFlightReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledInFlightReq")
            .field("amount", &self.amount)
            .field("extractor", &self.extractor)
            .finish()
    }
}

/// RAII permit guard that releases the in-flight slot automatically on Drop.
pub struct InFlightGuard {
    limiter: Arc<CompiledInFlightReq>,
    key: InFlightKey,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.limiter.release(self.key);
    }
}

impl CompiledInFlightReq {
    pub fn compile(cfg: &TraefikInFlightReq) -> Result<Self, String> {
        if cfg.amount <= 0 {
            return Err("inFlightReq.amount must be > 0".to_string());
        }
        let amount = usize::try_from(cfg.amount)
            .map_err(|_| "inFlightReq.amount out of range".to_string())?;

        let extractor = match &cfg.source_criterion {
            None => KeyExtractor::Global,
            Some(sc) => {
                if let Some(hdr) = sc
                    .request_header_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    KeyExtractor::Header(parse_safe_header_name(
                        hdr,
                        "inFlightReq.sourceCriterion.requestHeaderName",
                    )?)
                } else if sc.request_host == Some(true) {
                    KeyExtractor::Host
                } else {
                    KeyExtractor::Ip(CompiledIpStrategy::compile(sc.ip_strategy.as_ref())?)
                }
            }
        };

        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }

        Ok(Self {
            amount,
            extractor,
            global_count: AtomicUsize::new(0),
            shards,
        })
    }

    fn resolve_key(
        &self,
        peer_ip: IpAddr,
        client_ip: IpAddr,
        is_l7_trusted: bool,
        headers: &HeaderMap,
        host: Option<&str>,
    ) -> InFlightKey {
        match &self.extractor {
            KeyExtractor::Global => InFlightKey::Global,
            KeyExtractor::Ip(strat) => {
                let ip = strat
                    .extract_ip(peer_ip, client_ip, is_l7_trusted, headers)
                    .unwrap_or_else(|| client_ip.to_canonical());
                InFlightKey::Ip(ip)
            }
            KeyExtractor::Header(hn) => match headers.get(hn) {
                Some(v) => InFlightKey::from_bytes(v.as_bytes().trim_ascii()),
                None => InFlightKey::from_bytes(b""),
            },
            KeyExtractor::Host => {
                let trimmed = host.unwrap_or("").trim();
                crate::router::with_normalized_host(trimmed, |norm| {
                    Some(InFlightKey::from_bytes(norm.as_bytes()))
                })
                .unwrap_or_else(|| {
                    let raw = crate::util::strip_host_port(trimmed);
                    crate::util::with_ascii_lowercased_253(raw, |lower| {
                        InFlightKey::from_bytes(lower.as_bytes())
                    })
                    .unwrap_or_else(|| InFlightKey::from_bytes(raw.to_ascii_lowercase().as_bytes()))
                })
            }
        }
    }

    /// Try to acquire an in-flight slot; returns `Some(InFlightGuard)` on success or `None` when
    /// `amount` is already reached (caller returns `429 Too Many Requests`).
    pub fn try_acquire(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        client_ip: IpAddr,
        is_l7_trusted: bool,
        headers: &HeaderMap,
        host: Option<&str>,
    ) -> Option<InFlightGuard> {
        let key = self.resolve_key(peer_ip, client_ip, is_l7_trusted, headers, host);
        if matches!(key, InFlightKey::Global) {
            let mut cur = self.global_count.load(Ordering::Acquire);
            loop {
                if cur >= self.amount {
                    return None;
                }
                match self.global_count.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Some(InFlightGuard {
                            limiter: Arc::clone(self),
                            key,
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
        }

        let shard = &self.shards[key.shard_index()];
        let mut map = shard.lock();
        if let Some(count) = map.get_mut(&key) {
            if *count >= self.amount {
                return None;
            }
            *count += 1;
        } else {
            if map.len() >= MAX_KEYS_PER_SHARD {
                return None;
            }
            map.insert(key, 1);
        }
        Some(InFlightGuard {
            limiter: Arc::clone(self),
            key,
        })
    }

    fn release(&self, key: InFlightKey) {
        if matches!(key, InFlightKey::Global) {
            self.global_count.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let shard = &self.shards[key.shard_index()];
        let mut map = shard.lock();
        if let Some(count) = map.get_mut(&key) {
            if *count <= 1 {
                map.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pangolin::traefik_types::TraefikSourceCriterion;
    use http::header::HeaderValue;
    use std::net::Ipv4Addr;

    #[test]
    fn enforces_limit_and_releases_on_drop() {
        let lim = Arc::new(
            CompiledInFlightReq::compile(&TraefikInFlightReq {
                amount: 2,
                source_criterion: None,
            })
            .unwrap(),
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let h = HeaderMap::new();
        let g1 = lim.try_acquire(ip, ip, false, &h, None).expect("slot 1");
        let g2 = lim.try_acquire(ip, ip, false, &h, None).expect("slot 2");
        assert!(
            lim.try_acquire(ip, ip, false, &h, None).is_none(),
            "3rd must be rejected"
        );
        drop(g1);
        let g3 = lim
            .try_acquire(ip, ip, false, &h, None)
            .expect("reclaimed slot");
        drop(g2);
        drop(g3);
        assert_eq!(lim.global_count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn isolates_per_header_and_per_host_keys() {
        let lim = Arc::new(
            CompiledInFlightReq::compile(&TraefikInFlightReq {
                amount: 1,
                source_criterion: Some(TraefikSourceCriterion {
                    request_header_name: Some("X-Tenant".into()),
                    ..Default::default()
                }),
            })
            .unwrap(),
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut h1 = HeaderMap::new();
        h1.insert("x-tenant", HeaderValue::from_static("a"));
        let mut h2 = HeaderMap::new();
        h2.insert("x-tenant", HeaderValue::from_static("b"));

        let g1 = lim.try_acquire(ip, ip, false, &h1, None).expect("tenant a");
        assert!(lim.try_acquire(ip, ip, false, &h1, None).is_none());
        let g2 = lim.try_acquire(ip, ip, false, &h2, None).expect("tenant b");
        drop(g1);
        drop(g2);
        assert!(lim.shards.iter().all(|s| s.lock().is_empty()));

        // Per-host keying must normalize case, strip :port, and RFC 5952-canonicalize IPv6
        let host_lim = Arc::new(
            CompiledInFlightReq::compile(&TraefikInFlightReq {
                amount: 1,
                source_criterion: Some(TraefikSourceCriterion {
                    request_host: Some(true),
                    ..Default::default()
                }),
            })
            .unwrap(),
        );
        let empty = HeaderMap::new();
        let gh = host_lim
            .try_acquire(ip, ip, false, &empty, Some("Example.COM.:443"))
            .expect("dns host");
        assert!(host_lim
            .try_acquire(ip, ip, false, &empty, Some("example.com"))
            .is_none());
        drop(gh);

        let gv6 = host_lim
            .try_acquire(ip, ip, false, &empty, Some("[::1]:8443"))
            .expect("ipv6 host");
        assert!(
            host_lim
                .try_acquire(ip, ip, false, &empty, Some("[0:0:0:0:0:0:0:1]"))
                .is_none(),
            "IPv6 variants must map to the same inFlightReq host bucket"
        );
        drop(gv6);
        assert!(host_lim.shards.iter().all(|s| s.lock().is_empty()));
    }
}
