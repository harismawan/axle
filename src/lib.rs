#![deny(unsafe_code)]

#[cfg(feature = "pangolin")]
pub mod acme;
pub mod cluster;
pub mod config;
pub mod core;
#[cfg(feature = "k8s")]
pub mod k8s;
pub mod middleware;
pub mod net;
#[cfg(feature = "pangolin")]
pub mod pangolin;
pub mod proxy;

pub use crate::core::{metrics, regex_engine, router, telemetry};
pub(crate) use crate::core::{sharded_map, util};
pub use crate::net::{http3, proxy_protocol, server, tls};
