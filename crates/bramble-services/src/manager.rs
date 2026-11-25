//! Lifecycle manager for Bramble's built-in async network services.

use std::sync::Mutex;

use bramble_config::Config;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use crate::ServiceError;
use crate::dhcp::{compile_pools, run_dhcp_server};
use crate::dns::run_dns_forwarder;
use crate::lease::LeaseTable;
use crate::wireguard::validate_wireguard;

/// Owns the background `tokio` runtime, live [`LeaseTable`], and active service tasks.
pub struct ServiceManager {
    runtime: Runtime,
    leases: LeaseTable,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ServiceManager {
    pub fn new() -> Result<Self, ServiceError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            leases: LeaseTable::new(),
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn leases(&self) -> &LeaseTable {
        &self.leases
    }

    /// Stop previous service tasks and start tasks for the newly committed `config`.
    pub fn reconcile(&self, config: &Config) -> Result<(), ServiceError> {
        validate_wireguard(config)?;

        let mut tasks = self.tasks.lock().expect("service tasks lock");
        for handle in tasks.drain(..) {
            handle.abort();
        }

        let pools = compile_pools(config);
        if !pools.is_empty() {
            let leases = self.leases.clone();
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_dhcp_server(pools, leases).await {
                    eprintln!("dhcp-server error: {err}");
                }
            }));
        }

        let dns = &config.service.dns_forwarder;
        if !dns.listen_address.is_empty() && !dns.upstream.is_empty() {
            let cfg = config.clone();
            let leases = self.leases.clone();
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_dns_forwarder(&cfg, leases).await {
                    eprintln!("dns-forwarder error: {err}");
                }
            }));
        }

        Ok(())
    }
}
