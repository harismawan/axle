use crate::k8s::client::{percent_encode_component, KubeClient, KubeError};
use crate::k8s::types::{Lease, LeaseObjectMeta, LeaseSpec};
use crate::util::LogThrottle;
use http::StatusCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::{info, warn};

const LEASE_DURATION_SECS: i32 = 15;
const RENEW_INTERVAL: Duration = Duration::from_secs(5);
const LEASE_RPC_TIMEOUT: Duration = Duration::from_secs(8);
const RELEASE_RPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Run a Kubernetes `coordination.k8s.io/v1` `Lease` leader-election loop.
///
/// Uses strictly monotonic observation timers (immune to cross-node clock skew), bounds RPC
/// latency below `LEASE_DURATION_SECS` to prevent split-brain status writes, notifies `leader_tx`
/// immediately on leadership transitions, and releases the lease best-effort on graceful shutdown.
pub async fn run_leader_election(
    client: KubeClient,
    namespace: String,
    lease_name: String,
    holder_identity: String,
    is_leader: Arc<AtomicBool>,
    leader_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let enc_ns = percent_encode_component(&namespace);
    let enc_name = percent_encode_component(&lease_name);
    let collection_path = format!("/apis/coordination.k8s.io/v1/namespaces/{enc_ns}/leases");
    let item_path = format!("{collection_path}/{enc_name}");

    // Track `(holder, renew_time, transitions, monotonic_observed_at)` — purely monotonic (no clock-skew races)
    let mut observed: Option<(String, String, i32, Instant)> = None;
    let mut lease_deadline: Option<Instant> = None;

    let failures = ElectionFailures(LogThrottle::new(60));
    let set_leader = |val: bool| {
        let prev = is_leader.swap(val, Ordering::AcqRel);
        if prev != val {
            let _ = leader_tx.send(val);
            if val {
                info!(
                    lease = %format!("{namespace}/{lease_name}"),
                    holder = %holder_identity,
                    "acquired Kubernetes leader election lease"
                );
            } else {
                warn!(
                    lease = %format!("{namespace}/{lease_name}"),
                    holder = %holder_identity,
                    "stepped down from Kubernetes leader election lease"
                );
            }
        }
    };

    loop {
        if *shutdown.borrow() {
            break;
        }

        // If our monotonic lease deadline has already elapsed before renewing, step down immediately
        if let Some(dl) = lease_deadline {
            if Instant::now() >= dl {
                lease_deadline = None;
                set_leader(false);
            }
        }

        let rpc_start = Instant::now();
        let rpc_deadline = tokio::time::Instant::now() + LEASE_RPC_TIMEOUT;
        let lease_expiry_sleep = async {
            match lease_deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    tokio::time::sleep(rem).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let lease_target = LeaseTarget {
            collection_path: &collection_path,
            item_path: &item_path,
            namespace: &namespace,
            lease_name: &lease_name,
            holder_identity: &holder_identity,
        };
        let attempt = tokio::select! {
            _ = shutdown.changed() => break,
            _ = lease_expiry_sleep => {
                // Step down strictly before the Lease expires on the API server to prevent split-brain.
                lease_deadline = None;
                set_leader(false);
                continue;
            }
            res = try_acquire_or_renew(
                &client,
                &lease_target,
                &mut observed,
                rpc_deadline,
            ) => res,
        };

        match attempt {
            Ok(true) => {
                // Deadline measured from rpc_start (conservative) minus safety margin
                let dl = rpc_start + Duration::from_secs((LEASE_DURATION_SECS - 1).max(1) as u64);
                if Instant::now() < dl {
                    lease_deadline = Some(dl);
                    set_leader(true);
                } else {
                    lease_deadline = None;
                    set_leader(false);
                }
            }
            Ok(false) => {
                lease_deadline = None;
                set_leader(false);
            }
            Err(err) => {
                if lease_deadline.is_none_or(|dl| Instant::now() >= dl) {
                    lease_deadline = None;
                    set_leader(false);
                }
                failures.log(&format!("{namespace}/{lease_name}"), &err);
            }
        }

        // Bound inter-attempt sleep so we never sleep past `lease_deadline` while still leader.
        let sleep_dur = match lease_deadline {
            Some(dl) => RENEW_INTERVAL.min(dl.saturating_duration_since(Instant::now())),
            None => RENEW_INTERVAL,
        };
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }

    // Best-effort release of the Lease on graceful shutdown so standby takes over without waiting 15s
    if is_leader.load(Ordering::Acquire) {
        set_leader(false);
        release_lease(&client, &item_path, &holder_identity).await;
    }
}

struct ElectionFailures(LogThrottle);

impl ElectionFailures {
    fn log(&self, lease: &str, err: &KubeError) {
        let Some(suppressed) = self.0.should_log() else {
            return;
        };
        let consequence = match err {
            KubeError::Api {
                status: StatusCode::FORBIDDEN,
                ..
            } => "no status is written, as this account may not get, create or update this Lease; allow it, or set --lease-namespace and --lease-name to one that it may use",
            _ => "no status is written while there is no leader",
        };
        warn!(lease, error = %err, consequence, suppressed, "leader election attempt failed; retrying");
    }
}

async fn release_lease(client: &KubeClient, item_path: &str, holder_identity: &str) {
    if let Ok(mut lease) = client
        .get_json_with_timeout::<Lease>(item_path, RELEASE_RPC_TIMEOUT)
        .await
    {
        if let Some(spec) = &mut lease.spec {
            if spec.holder_identity.as_deref() == Some(holder_identity) {
                spec.holder_identity = Some(String::new());
                spec.lease_duration_seconds = Some(1);
                spec.renew_time = Some(format_rfc3339_utc(SystemTime::now()));
                let _ = client
                    .put_json_with_timeout::<Lease, Lease>(item_path, &lease, RELEASE_RPC_TIMEOUT)
                    .await;
            }
        }
    }
}

struct LeaseTarget<'a> {
    collection_path: &'a str,
    item_path: &'a str,
    namespace: &'a str,
    lease_name: &'a str,
    holder_identity: &'a str,
}

async fn try_acquire_or_renew(
    client: &KubeClient,
    target: &LeaseTarget<'_>,
    observed: &mut Option<(String, String, i32, Instant)>,
    rpc_deadline: tokio::time::Instant,
) -> Result<bool, KubeError> {
    let LeaseTarget {
        collection_path,
        item_path,
        namespace,
        lease_name,
        holder_identity,
    } = *target;
    let remaining = || -> Result<Duration, KubeError> {
        let now = tokio::time::Instant::now();
        if now >= rpc_deadline {
            Err(KubeError::Http(
                "leader election RPC budget exceeded".into(),
            ))
        } else {
            Ok(rpc_deadline.saturating_duration_since(now))
        }
    };
    let now_rfc3339 = format_rfc3339_utc(SystemTime::now());

    match client
        .get_json_with_timeout::<Lease>(item_path, remaining()?)
        .await
    {
        Ok(mut lease) => {
            let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
            let cur_holder = spec.holder_identity.clone().unwrap_or_default();
            let cur_renew = spec.renew_time.clone().unwrap_or_default();
            let cur_transitions = spec.lease_transitions.unwrap_or(0);
            let dur_secs = spec
                .lease_duration_seconds
                .unwrap_or(LEASE_DURATION_SECS)
                .max(1) as u64;

            if cur_holder == holder_identity {
                spec.renew_time = Some(now_rfc3339.clone());
                spec.lease_duration_seconds = Some(LEASE_DURATION_SECS);
                match client
                    .put_json_with_timeout::<Lease, Lease>(item_path, &lease, remaining()?)
                    .await
                {
                    Ok(_) => {
                        *observed = Some((
                            holder_identity.to_string(),
                            now_rfc3339,
                            cur_transitions,
                            Instant::now(),
                        ));
                        Ok(true)
                    }
                    Err(KubeError::Api {
                        status: StatusCode::CONFLICT,
                        ..
                    }) => Ok(false),
                    Err(e) => Err(e),
                }
            } else {
                // Strictly monotonic expiry detection (matches client-go leaderelection; immune to clock skew)
                let expired = if cur_holder.is_empty() {
                    true
                } else {
                    match observed {
                        Some((obs_h, obs_r, obs_tr, obs_t))
                            if *obs_h == cur_holder
                                && *obs_r == cur_renew
                                && *obs_tr == cur_transitions =>
                        {
                            obs_t.elapsed() >= Duration::from_secs(dur_secs)
                        }
                        _ => {
                            *observed = Some((
                                cur_holder.clone(),
                                cur_renew.clone(),
                                cur_transitions,
                                Instant::now(),
                            ));
                            false
                        }
                    }
                };

                if !expired {
                    return Ok(false);
                }

                let next_transitions = cur_transitions.saturating_add(1);
                spec.holder_identity = Some(holder_identity.to_string());
                spec.lease_duration_seconds = Some(LEASE_DURATION_SECS);
                spec.acquire_time = Some(now_rfc3339.clone());
                spec.renew_time = Some(now_rfc3339.clone());
                spec.lease_transitions = Some(next_transitions);
                match client
                    .put_json_with_timeout::<Lease, Lease>(item_path, &lease, remaining()?)
                    .await
                {
                    Ok(_) => {
                        *observed = Some((
                            holder_identity.to_string(),
                            now_rfc3339,
                            next_transitions,
                            Instant::now(),
                        ));
                        Ok(true)
                    }
                    Err(KubeError::Api {
                        status: StatusCode::CONFLICT,
                        ..
                    }) => Ok(false),
                    Err(e) => Err(e),
                }
            }
        }
        Err(KubeError::Api {
            status: StatusCode::NOT_FOUND,
            ..
        }) => {
            let new_lease = Lease {
                api_version: Some("coordination.k8s.io/v1".to_string()),
                kind: Some("Lease".to_string()),
                metadata: LeaseObjectMeta {
                    name: Some(lease_name.to_string()),
                    namespace: Some(namespace.to_string()),
                    ..Default::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(holder_identity.to_string()),
                    lease_duration_seconds: Some(LEASE_DURATION_SECS),
                    acquire_time: Some(now_rfc3339.clone()),
                    renew_time: Some(now_rfc3339.clone()),
                    lease_transitions: Some(0),
                    ..Default::default()
                }),
            };
            match client
                .post_json_with_timeout::<Lease, Lease>(collection_path, &new_lease, remaining()?)
                .await
            {
                Ok(_) => {
                    *observed = Some((holder_identity.to_string(), now_rfc3339, 0, Instant::now()));
                    Ok(true)
                }
                Err(KubeError::Api {
                    status: StatusCode::CONFLICT,
                    ..
                }) => Ok(false),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// Format a `SystemTime` as Kubernetes `MicroTime` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
pub(crate) fn format_rfc3339_utc(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (year, month, day, hour, minute, second) = crate::util::unix_to_utc_ymdhms(dur.as_secs());
    let micros = dur.subsec_micros();
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_permission_for_the_lease_is_logged_with_what_helps() {
        let forbidden = KubeError::Api {
            status: StatusCode::FORBIDDEN,
            message: "leases is forbidden".into(),
        };
        let logs = crate::util::captured_logs(|| {
            let failures = ElectionFailures(LogThrottle::new(60));
            (0..5).for_each(|_| failures.log("infra/other", &forbidden));
        });
        assert_eq!(logs.lines().count(), 1, "{logs}");
        for expected in ["WARN", "infra/other", "leases is forbidden", "--lease-name"] {
            assert!(logs.contains(expected), "{expected}: {logs}");
        }
    }

    #[test]
    fn rfc3339_formats_unix_epoch_and_modern_dates() {
        assert_eq!(
            format_rfc3339_utc(UNIX_EPOCH),
            "1970-01-01T00:00:00.000000Z"
        );
        let ts = UNIX_EPOCH + Duration::from_secs(1_765_432_100);
        let s = format_rfc3339_utc(ts);
        assert!(s.starts_with("2025-12-11T") && s.ends_with('Z'), "got: {s}");
    }
}
