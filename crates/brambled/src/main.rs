//! Bramble unified routing and firewall daemon.

use std::path::PathBuf;
use std::sync::Arc;

use bramble_config::ConfigStore;
use bramble_services::ServiceManager;

struct CliArgs {
    config_path: PathBuf,
    apply_once: bool,
}

fn main() {
    let args = parse_args();
    let mut store = if args.config_path.exists() {
        match ConfigStore::load_json_file(&args.config_path) {
            Ok(s) => {
                eprintln!("Loaded configuration from {}", args.config_path.display());
                s
            }
            Err(err) => {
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
            eprintln!("warning: initial dataplane reconcile failed: {err}");
            if args.apply_once {
                std::process::exit(1);
            }
        }
    }

    if args.apply_once {
        return;
    }

    let services = match ServiceManager::new() {
        Ok(mgr) => {
            if let Err(err) = mgr.reconcile(store.running()) {
                eprintln!("warning: initial service reconcile failed: {err}");
            }
            Some(Arc::new(mgr))
        }
        Err(err) => {
            eprintln!("warning: failed to start service manager: {err}");
            None
        }
    };

    if let Err(err) = bramble_cli::run_repl(store, Some(args.config_path), services) {
        eprintln!("fatal: {err}");
        std::process::exit(1);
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
