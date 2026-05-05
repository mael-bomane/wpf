//! Binary entrypoint. Parses CLI, loads config, starts the pipeline, and
//! either runs the TUI (default) or a one-shot admin subcommand.

use std::{io::Write, path::PathBuf, process::ExitCode, sync::Arc};

use clap::Parser;
use tracing_subscriber::EnvFilter;

use wpf::{
    bus,
    cli::{Cli, Cmd, ExportFormat, RuleAction},
    config::Config,
    error::Result,
    persist,
    rules::{enforcer::NullEnforcer, Rule, RuleEngine, RuleScope, RuleTarget},
    store::Store,
    tui,
};

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wpf: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let mut cfg = Config::load(cli.config.as_deref())?;
    cfg.override_db(cli.db.clone());
    cfg.ensure_dirs()?;

    let store = Store::open(&cfg.db_path)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).min(4))
        .build()
        .map_err(wpf::error::Error::from)?;

    let res = rt.block_on(async move { dispatch(cli, cfg, store).await });
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    res
}

async fn dispatch(cli: Cli, cfg: Config, store: Store) -> Result<()> {
    match cli.cmd.unwrap_or(Cmd::Monitor) {
        Cmd::Monitor => run_tui(cfg, store).await,
        Cmd::Rules { action } => rules_admin(action, store).await,
        Cmd::Export { out, format } => export(out, format, store).await,
    }
}

async fn run_tui(cfg: Config, store: Store) -> Result<()> {
    let (tx, rx_tui) = bus::channel();
    let rx_persist = tx.subscribe();

    let (source, enforcer) =
        wpf::ebpf::spawn(tx.clone(), store.clone(), cfg.cgroup_path.clone()).await?;

    // Persistence task.
    let persist_store = store.clone();
    let persist_task = tokio::spawn(persist::run(rx_persist, persist_store));

    // Rule engine, seeded from the DB + wired to the enforcer.
    let engine = RuleEngine::new(store.clone(), enforcer.clone())?;

    // TUI run loop.
    let result = tui::run(cfg, store.clone(), engine, rx_tui).await;

    // Graceful shutdown.
    source.abort();
    persist_task.abort();
    store.close_session()?;
    result
}

async fn rules_admin(action: RuleAction, store: Store) -> Result<()> {
    let enforcer: Arc<dyn wpf::rules::enforcer::Enforcer> = Arc::new(NullEnforcer::new());
    let engine = RuleEngine::new(store.clone(), enforcer)?;
    match action {
        RuleAction::List => {
            for r in engine.snapshot() {
                println!(
                    "#{:<4} {:<11} {:<6} {}={}  {}",
                    r.id.map(|i| i.0).unwrap_or(0),
                    r.scope.as_str(),
                    r.kind.as_str(),
                    r.target.display_kind(),
                    r.target.display_value(),
                    r.note.as_deref().unwrap_or("")
                );
            }
        }
        RuleAction::Add { target, note, session } => {
            let target = parse_target(&target)?;
            let scope = if session { RuleScope::Session } else { RuleScope::Persistent };
            let id = engine.add(Rule::new_block(scope, target, note))?;
            println!("added rule #{}", id.0);
        }
        RuleAction::Remove { id } => {
            engine.remove(wpf::rules::RuleId(id))?;
            println!("removed rule #{id}");
        }
        RuleAction::Import { path } => {
            let buf = std::fs::read_to_string(&path)?;
            let rules: Vec<Rule> = serde_json::from_str(&buf)
                .map_err(|e| wpf::error::Error::Parse(e.to_string()))?;
            let mut ok = 0usize;
            for r in rules {
                if engine.add(r).is_ok() {
                    ok += 1;
                }
            }
            println!("imported {ok} rule(s)");
        }
    }
    Ok(())
}

async fn export(out: String, format: ExportFormat, store: Store) -> Result<()> {
    let rows = store.recent_events(1_000_000)?;
    let mut sink: Box<dyn Write> = if out == "-" {
        Box::new(std::io::stdout())
    } else {
        Box::new(std::fs::File::create(PathBuf::from(out))?)
    };
    match format {
        ExportFormat::Jsonl => {
            for r in rows {
                let j = serde_json::to_string(&r)
                    .map_err(|e| wpf::error::Error::Parse(e.to_string()))?;
                writeln!(sink, "{j}")?;
            }
        }
        ExportFormat::Csv => {
            writeln!(
                sink,
                "id,session_id,ts_ms,kind,protocol,direction,pid,uid,comm,laddr,lport,raddr,rport,bytes_sent,bytes_recv,domain"
            )?;
            for r in rows {
                writeln!(
                    sink,
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                    r.id,
                    r.session_id,
                    r.ts_ms,
                    r.kind,
                    r.protocol,
                    r.direction,
                    r.pid.map(|v| v.to_string()).unwrap_or_default(),
                    r.uid.map(|v| v.to_string()).unwrap_or_default(),
                    r.comm.unwrap_or_default(),
                    r.laddr.unwrap_or_default(),
                    r.lport.map(|v| v.to_string()).unwrap_or_default(),
                    r.raddr.unwrap_or_default(),
                    r.rport.map(|v| v.to_string()).unwrap_or_default(),
                    r.bytes_sent,
                    r.bytes_recv,
                    r.domain.unwrap_or_default(),
                )?;
            }
        }
    }
    Ok(())
}

fn parse_target(s: &str) -> Result<RuleTarget> {
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| wpf::error::Error::Parse(format!("target must be kind=value, got {s:?}")))?;
    RuleTarget::parse(k, v)
        .ok_or_else(|| wpf::error::Error::Parse(format!("invalid target {s:?}")))
}

fn init_tracing(verbose: u8) {
    let filter = match verbose {
        0 => "wpf=info",
        1 => "wpf=debug",
        _ => "wpf=trace",
    };
    // The TUI owns the terminal, so stderr logs are invisible. Always
    // tee to a file the user can `tail -f` while wpf is running.
    let log_path = std::env::var("WPF_LOG").ok().map(PathBuf::from).unwrap_or_else(|| {
        dirs::state_dir()
            .or_else(dirs::cache_dir)
            .unwrap_or_else(std::env::temp_dir)
            .join("wpf")
            .join("wpf.log")
    });
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let writer: Box<dyn Write + Send> = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(f) => Box::new(f),
        Err(_) => Box::new(std::io::stderr()),
    };
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)))
        .with_target(false)
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(writer));
    let _ = subscriber.try_init();
    eprintln!("wpf: logs → {}", log_path.display());
}
