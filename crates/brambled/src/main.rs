//! Bramble unified routing and firewall daemon.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bramble_config::ConfigStore;
use bramble_services::ServiceManager;

struct CliArgs {
    config_path: PathBuf,
    apply_once: bool,
}

fn main() {
    let mut raw_args = std::env::args().skip(1);
    if let Some(first) = raw_args.next()
        && first == "--hash-password"
    {
        let pw = raw_args.next().unwrap_or_else(|| {
            eprintln!("usage: brambled --hash-password <password>");
            std::process::exit(1);
        });
        match bramble_config::hash_password(&pw) {
            Ok(h) => {
                println!("{h}");
                return;
            }
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
    }

    if cfg!(target_os = "linux") {
        // Suppress KERN_INFO console spam (e.g. r8169 PHY/link-up) from overwriting `bramble login:`.
        let _ = std::fs::write("/proc/sys/kernel/printk", "4 4 1 7\n");
    }

    let args = parse_args();
    let mut config_loaded_ok = true;
    let mut store = if args.config_path.exists() {
        match ConfigStore::load_json_file(&args.config_path) {
            Ok(s) => {
                eprintln!("Loaded configuration from {}", args.config_path.display());
                s
            }
            Err(err) => {
                config_loaded_ok = false;
                eprintln!(
                    "warning: failed to load {}: {err}; starting with default config",
                    args.config_path.display()
                );
                ConfigStore::default()
            }
        }
    } else {
        ConfigStore::default()
    };

    let mut dataplane_ok = true;
    if bramble_dataplane::is_supported() {
        let mut discovered = store.running().clone();
        match bramble_dataplane::discover_hardware_macs(&mut discovered) {
            Ok(true) => {
                store = ConfigStore::new(discovered);
            }
            Ok(false) => {}
            Err(err) => eprintln!("warning: hardware MAC discovery failed: {err}"),
        }

        if let Err(err) = bramble_dataplane::reconcile_all(store.running()) {
            dataplane_ok = false;
            eprintln!("warning: initial dataplane reconcile failed: {err}");
            if args.apply_once {
                std::process::exit(1);
            }
        }
    }

    if args.apply_once {
        return;
    }

    let ssh_port = store.running().system.ssh.port;
    let store = Arc::new(Mutex::new(store));

    let services = match ServiceManager::new() {
        Ok(mgr) => {
            let mut services_ok = true;
            {
                let guard = store.lock().expect("config store lock");
                if let Err(err) = mgr.reconcile(guard.running()) {
                    services_ok = false;
                    eprintln!("warning: initial service reconcile failed: {err}");
                }
            }
            let mgr = Arc::new(mgr);
            let key_dir = args
                .config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."))
                .to_path_buf();
            mgr.audit_log().set_path(key_dir.join("audit.jsonl"));
            if config_loaded_ok && dataplane_ok && services_ok {
                if let Some(msg) = bramble_services::upgrade::confirm_boot_ok(&key_dir) {
                    eprintln!("{msg}");
                    mgr.logger().notice("upgrade", msg);
                }
            } else {
                let reason = format!(
                    "upgrade: NOT confirming boot-ok (config_loaded_ok={config_loaded_ok}, dataplane_ok={dataplane_ok}, services_ok={services_ok}); A/B watchdog rollback remains armed"
                );
                eprintln!("{reason}");
                mgr.logger().error("upgrade", reason);
            }
            let ssh_store = Arc::clone(&store);
            let ssh_cfg_path = Some(args.config_path.clone());
            let ssh_svc = Some(Arc::clone(&mgr));
            let api_store = Arc::clone(&store);
            let api_cfg_path = Some(args.config_path.clone());
            let api_svc = Some(Arc::clone(&mgr));
            mgr.runtime().spawn(async move {
                if let Err(err) = bramble_cli::ssh::run_ssh_server(
                    ssh_port,
                    key_dir,
                    ssh_store,
                    ssh_cfg_path,
                    ssh_svc,
                )
                .await
                {
                    eprintln!("ssh server error: {err}");
                }
            });
            mgr.runtime().spawn(async move {
                bramble_cli::api::run_api_server(api_store, api_cfg_path, api_svc).await;
            });
            Some(mgr)
        }
        Err(err) => {
            eprintln!("warning: failed to start service manager: {err}");
            None
        }
    };

    loop {
        if let Err(err) = bramble_cli::run_repl(
            Arc::clone(&store),
            Some(args.config_path.clone()),
            services.clone(),
        ) {
            eprintln!("fatal: {err}");
            std::process::exit(1);
        }
        if std::process::id() != 1 {
            break;
        }
    }
}

fn parse_args() -> CliArgs {
    let mut config_path = if cfg!(target_os = "linux") {
        PathBuf::from("/config/running.json")
    } else {
        PathBuf::from("bramble.json")
    };
    let mut apply_once = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                if let Some(path) = args.next() {
                    config_path = PathBuf::from(path);
                }
            }
            "--apply-once" => apply_once = true,
            _ => {}
        }
    }

    CliArgs {
        config_path,
        apply_once,
    }
}
