use fnxvm_auth_gate::config::GateConfig;
use fnxvm_auth_gate::crypto::{generate_session_secret, hash_password_argon2id};
use fnxvm_auth_gate::{AppState, build_router};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::net::UnixListener;
use zeroize::Zeroize;

fn prepare_socket_path(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn run_hash_password_cli() -> i32 {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("fnxvm-auth-gate: failed to read stdin: {err}");
        return 1;
    }
    while input.ends_with('\n') || input.ends_with('\r') {
        input.pop();
    }
    let result = hash_password_argon2id(&input);
    input.zeroize();
    match result {
        Ok(phc) => {
            println!("{phc}");
            0
        }
        Err(err) => {
            eprintln!("fnxvm-auth-gate: {err}");
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--hash-password") {
        std::process::exit(run_hash_password_cli());
    }
    if args.iter().any(|a| a == "--generate-secret") {
        println!("{}", generate_session_secret());
        return;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("fnxvm-auth-gate {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let config = GateConfig::from_env();
    let socket_path = config.socket_path.clone();

    let state = match AppState::from_config(config) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("fnxvm-auth-gate: failed to initialize state database: {err}");
            std::process::exit(1);
        }
    };

    if state.secrets.get().is_none() {
        eprintln!(
            "fnxvm-auth-gate: warning: secrets.env missing or invalid (serving fail-closed 500)"
        );
    }

    if let Err(err) = prepare_socket_path(&socket_path) {
        eprintln!("fnxvm-auth-gate: socket setup error: {err}");
        std::process::exit(1);
    }

    let listener = match UnixListener::bind(&socket_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "fnxvm-auth-gate: failed to bind unix socket {}: {err}",
                socket_path.display()
            );
            std::process::exit(1);
        }
    };

    if let Err(err) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)) {
        eprintln!("fnxvm-auth-gate: failed to chmod 0600 socket: {err}");
        std::process::exit(1);
    }

    let app = build_router(state);
    let server = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal());
    if let Err(err) = server.await {
        eprintln!("fnxvm-auth-gate: server error: {err}");
        let _ = fs::remove_file(&socket_path);
        std::process::exit(1);
    }
    let _ = fs::remove_file(&socket_path);
}
