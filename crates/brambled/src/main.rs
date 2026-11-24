//! Bramble unified routing and firewall daemon.

use std::path::PathBuf;

use bramble_config::ConfigStore;

fn main() {
    let config_path = parse_config_arg();
    let store = if config_path.exists() {
        match ConfigStore::load_json_file(&config_path) {
            Ok(s) => {
                eprintln!("Loaded configuration from {}", config_path.display());
                s
            }
            Err(err) => {
                eprintln!(
                    "warning: failed to load {}: {err}; starting with default config",
                    config_path.display()
                );
                ConfigStore::default()
            }
        }
    } else {
        ConfigStore::default()
    };

    if let Err(err) = bramble_cli::run_repl(store, Some(config_path)) {
        eprintln!("fatal: {err}");
        std::process::exit(1);
    }
}

fn parse_config_arg() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config"
            && let Some(path) = args.next()
        {
            return PathBuf::from(path);
        }
    }
    if cfg!(target_os = "linux") {
        PathBuf::from("/config/running.json")
    } else {
        PathBuf::from("bramble.json")
    }
}
