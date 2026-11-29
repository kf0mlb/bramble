//! PPPoE client supervisor (`pppd` + `rp-pppoe.so`) for WAN and VLAN interfaces.

use std::time::Duration;

use bramble_config::schema::{Config, PppoeAuto, PppoeConfig};

use crate::ServiceError;
use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppoeSession {
    pub unit: u16,
    pub parent_ifname: String,
    pub config: PppoeConfig,
}

/// Collect all enabled PPPoE sessions across ethernet, VLAN, and bonding interfaces.
pub fn collect_pppoe_sessions(config: &Config) -> Vec<PppoeSession> {
    let mut sessions = Vec::new();
    for (ifname, eth) in &config.interfaces.ethernet {
        if eth.disable {
            continue;
        }
        for (&unit, cfg) in &eth.pppoe {
            if !cfg.disable {
                sessions.push(PppoeSession {
                    unit,
                    parent_ifname: ifname.clone(),
                    config: cfg.clone(),
                });
            }
        }
        for (vid, vlan) in &eth.vif {
            if vlan.disable {
                continue;
            }
            for (&unit, cfg) in &vlan.pppoe {
                if !cfg.disable {
                    sessions.push(PppoeSession {
                        unit,
                        parent_ifname: format!("{ifname}.{vid}"),
                        config: cfg.clone(),
                    });
                }
            }
        }
    }
    for (bond_name, bond) in &config.interfaces.bonding {
        if bond.disable {
            continue;
        }
        for (&unit, cfg) in &bond.pppoe {
            if !cfg.disable {
                sessions.push(PppoeSession {
                    unit,
                    parent_ifname: bond_name.clone(),
                    config: cfg.clone(),
                });
            }
        }
        for (vid, vlan) in &bond.vif {
            if vlan.disable {
                continue;
            }
            for (&unit, cfg) in &vlan.pppoe {
                if !cfg.disable {
                    sessions.push(PppoeSession {
                        unit,
                        parent_ifname: format!("{bond_name}.{vid}"),
                        config: cfg.clone(),
                    });
                }
            }
        }
    }
    sessions
}

fn quote_ppp(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Render `/etc/ppp/peers/bramble-pppoe<unit>` options for `pppd` + `rp-pppoe.so`.
pub fn render_pppoe_peer_file(session: &PppoeSession) -> String {
    let mtu = session.config.mtu.unwrap_or(1492);
    let user = session.config.user_id.as_deref().unwrap_or("");
    let pass = session.config.password.as_deref().unwrap_or("");

    let mut out = format!(
        "plugin rp-pppoe.so {parent}\n\
         ifname pppoe{unit}\n\
         user {user}\n\
         password {pass}\n\
         mtu {mtu}\n\
         mru {mtu}\n\
         noauth\n\
         noipdefault\n\
         hide-password\n\
         lcp-echo-interval 20\n\
         lcp-echo-failure 3\n\
         persist\n\
         maxfail 0\n\
         holdoff 5\n\
         nodetach\n",
        parent = session.parent_ifname,
        unit = session.unit,
        user = quote_ppp(user),
        pass = quote_ppp(pass),
    );

    if let Some(svc) = &session.config.service_name {
        out.push_str(&format!("rp_pppoe_service {}\n", quote_ppp(svc)));
    }
    match session.config.default_route {
        PppoeAuto::Auto => out.push_str("defaultroute\nreplacedefaultroute\n"),
        PppoeAuto::None => out.push_str("nodefaultroute\n"),
    }
    if session.config.name_server == PppoeAuto::Auto {
        out.push_str("usepeerdns\n");
    }
    out
}

/// Supervise a `pppd` process for the given PPPoE session until aborted.
pub async fn run_pppoe_session(
    session: PppoeSession,
    logger: Option<LogRingBuffer>,
) -> Result<(), ServiceError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;

        let peers_dir = std::path::Path::new("/etc/ppp/peers");
        std::fs::create_dir_all(peers_dir)?;
        let _ = std::fs::create_dir_all("/var/run/ppp");

        let peer_name = format!("bramble-pppoe{}", session.unit);
        let peer_path = peers_dir.join(&peer_name);
        std::fs::write(&peer_path, render_pppoe_peer_file(&session))?;
        let _ = std::fs::set_permissions(&peer_path, std::fs::Permissions::from_mode(0o600));

        if let Some(log) = &logger {
            log.info(
                "pppoe",
                format!(
                    "starting pppoe{} on {} (user={})",
                    session.unit,
                    session.parent_ifname,
                    session.config.user_id.as_deref().unwrap_or("")
                ),
            );
        }

        loop {
            let mut cmd = tokio::process::Command::new("pppd");
            cmd.arg("call").arg(&peer_name).kill_on_drop(true);
            match cmd.status().await {
                Ok(status) => {
                    if let Some(log) = &logger {
                        log.warn(
                            "pppoe",
                            format!("pppoe{} exited with {status}; retrying in 5s", session.unit),
                        );
                    }
                }
                Err(err) => {
                    if let Some(log) = &logger {
                        log.error(
                            "pppoe",
                            format!("failed to launch pppd for pppoe{}: {err}", session.unit),
                        );
                    }
                    return Err(ServiceError::Io(err));
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (session, logger);
        futures_pending_forever().await;
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
async fn futures_pending_forever() {
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(test)]
mod tests {
    use bramble_config::ConfigStore;

    use super::*;

    fn tok(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn collects_pppoe_from_vlan_and_renders_peer_file() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 user-id user@isp.net"))
            .unwrap();
        store
            .set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 password secret"))
            .unwrap();
        store
            .set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 service-name fiber"))
            .unwrap();
        store
            .set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 mtu 1492"))
            .unwrap();
        store.commit().unwrap();

        let sessions = collect_pppoe_sessions(store.running());
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].unit, 0);
        assert_eq!(sessions[0].parent_ifname, "eth0.201");

        let peer = render_pppoe_peer_file(&sessions[0]);
        assert!(peer.contains("plugin rp-pppoe.so eth0.201"));
        assert!(peer.contains("ifname pppoe0"));
        assert!(peer.contains("user \"user@isp.net\""));
        assert!(peer.contains("password \"secret\""));
        assert!(peer.contains("mtu 1492"));
        assert!(peer.contains("rp_pppoe_service \"fiber\""));
        assert!(peer.contains("defaultroute"));
        assert!(peer.contains("usepeerdns"));
    }
}
