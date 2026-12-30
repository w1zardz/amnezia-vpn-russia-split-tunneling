use std::process::ExitCode;

use clap::Parser;

use amnezia_route_sync::audit::{run_analyze_log, run_privacy_scan};
use amnezia_route_sync::bootstrap::run_render_bootstrap;
use amnezia_route_sync::build::{BuildOptions, run_build, verify_dist};
use amnezia_route_sync::catalog::run_catalog_check;
use amnezia_route_sync::cli::{
    Cli, Commands, GuardCommand, ProbeCommand, SmbCommand, StartupCommand,
};
use amnezia_route_sync::error::Result;
use amnezia_route_sync::external::{ImportExternalOptions, run_import_external};
use amnezia_route_sync::refresh::{RefreshOptions, run_refresh_prefixes};
use amnezia_route_sync::resolve::{ResolveOptions, run_resolve_domains};
use amnezia_route_sync::sync::{SyncOptions, run_self_test, run_sync};

fn dispatch(cli: Cli) -> Result<u8> {
    match cli.command {
        None => {
            let opts = cli.sync_flags.to_sync_options();
            run_platform_sync(&opts)?;
            Ok(0)
        }
        Some(Commands::Sync(args)) => {
            let opts = args.to_sync_options();
            run_platform_sync(&opts)?;
            Ok(0)
        }
        Some(Commands::Install { sync, daily_fast }) => {
            let opts = sync.to_sync_options();
            run_platform_install(&opts, daily_fast)?;
            Ok(0)
        }
        Some(Commands::Uninstall) => {
            run_platform_uninstall()?;
            Ok(0)
        }
        Some(Commands::Status { state_dir }) => {
            run_platform_status(state_dir.as_deref())?;
            Ok(0)
        }
        Some(Commands::Recover {
            state_dir,
            allow_vpn_reconnect,
        }) => {
            let opts = SyncOptions {
                recover_only: true,
                state_dir,
                allow_vpn_reconnect,
                ..Default::default()
            };
            run_platform_sync(&opts)?;
            Ok(0)
        }
        Some(Commands::ApplyDeferred { state_dir }) => {
            let opts = SyncOptions {
                apply_deferred: true,
                state_dir,
                ..Default::default()
            };
            run_platform_sync(&opts)?;
            Ok(0)
        }
        Some(Commands::SelfTest { source }) => {
            run_self_test(source.as_deref())?;
            Ok(0)
        }
        Some(Commands::Smb { action }) => {
            run_platform_smb(action)?;
            Ok(0)
        }
        Some(Commands::Guard { action }) => {
            run_platform_guard(action)?;
            Ok(0)
        }
        Some(Commands::Startup { action }) => {
            run_platform_startup(action)?;
            Ok(0)
        }
        Some(Commands::Probe { action }) => run_platform_probe(action),
        Some(Commands::Catalog { root }) => {
            run_catalog_check(&root)?;
            Ok(0)
        }
        Some(Commands::Build {
            root,
            output_dir,
            personal,
            with_external,
            no_ips,
            domain_ips,
            date,
            dry_run,
        }) => {
            run_build(&BuildOptions {
                root,
                output_dir,
                personal,
                with_external,
                no_ips,
                domain_ips,
                built_date: date,
                dry_run,
            })?;
            Ok(0)
        }
        Some(Commands::VerifyDist { root }) => {
            verify_dist(&root)?;
            Ok(0)
        }
        Some(Commands::ResolveDomains {
            root,
            output,
            asn_table,
            no_competitors,
            with_external,
            limit,
            dry_run,
        }) => {
            run_resolve_domains(&ResolveOptions {
                root,
                output,
                asn_table,
                no_competitors,
                with_external,
                limit,
                dry_run,
            })?;
            Ok(0)
        }
        Some(Commands::RefreshPrefixes {
            root,
            output,
            external,
            no_expand,
            no_competitors,
            with_external,
            asn_table,
            dry_run,
        }) => {
            run_refresh_prefixes(&RefreshOptions {
                root,
                output,
                external,
                no_expand,
                no_competitors,
                with_external,
                asn_table,
                dry_run,
            })?;
            Ok(0)
        }
        Some(Commands::ImportExternal {
            root,
            output,
            report,
            candidates,
            asn_table,
            limit,
            dry_run,
        }) => {
            run_import_external(&ImportExternalOptions {
                root,
                output,
                report,
                candidates,
                asn_table,
                limit,
                dry_run,
            })?;
            Ok(0)
        }
        Some(Commands::PrivacyScan { root }) => {
            run_privacy_scan(&root)?;
            Ok(0)
        }
        Some(Commands::AnalyzeLog {
            logs,
            since,
            latest_connection,
            attempts,
            state,
        }) => {
            run_analyze_log(
                &logs,
                since.as_deref(),
                latest_connection,
                attempts,
                state.as_deref(),
            )?;
            Ok(0)
        }
        Some(Commands::RenderBootstrap {
            output_dir,
            sha256_file,
            repo,
            tag,
        }) => {
            run_render_bootstrap(&output_dir, &sha256_file, &repo, tag.as_deref())?;
            Ok(0)
        }
    }
}

fn run_platform_sync(opts: &SyncOptions) -> Result<()> {
    #[cfg(windows)]
    {
        let backend = amnezia_route_sync::platform::windows::WindowsBackend::new();
        run_sync(&backend, opts)
    }
    #[cfg(target_os = "macos")]
    {
        let backend = amnezia_route_sync::platform::macos::MacosBackend;
        run_sync(&backend, opts)
    }
    #[cfg(target_os = "linux")]
    {
        let backend = amnezia_route_sync::platform::linux::LinuxBackend::new();
        run_sync(&backend, opts)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = opts;
        Err(amnezia_route_sync::error::AppError::Update(
            "Текущая ОС не поддерживается для клиентской синхронизации AmneziaVPN".to_string(),
        ))
    }
}

fn run_platform_install(opts: &SyncOptions, daily_fast: bool) -> Result<()> {
    #[cfg(windows)]
    {
        amnezia_route_sync::platform::windows::run_install(opts, daily_fast)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = daily_fast;
        amnezia_route_sync::platform::macos::run_install(opts)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = daily_fast;
        amnezia_route_sync::platform::linux::run_install(opts)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (opts, daily_fast);
        Err(amnezia_route_sync::error::AppError::Update(
            "Текущая ОС не поддерживается установщиком".to_string(),
        ))
    }
}

fn run_platform_uninstall() -> Result<()> {
    #[cfg(windows)]
    {
        amnezia_route_sync::platform::windows::run_uninstall()
    }
    #[cfg(target_os = "macos")]
    {
        amnezia_route_sync::platform::macos::run_uninstall()
    }
    #[cfg(target_os = "linux")]
    {
        amnezia_route_sync::platform::linux::run_uninstall()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Err(amnezia_route_sync::error::AppError::Update(
            "Текущая ОС не поддерживается удалением".to_string(),
        ))
    }
}

fn run_platform_status(state_dir: Option<&std::path::Path>) -> Result<()> {
    #[cfg(windows)]
    {
        amnezia_route_sync::platform::windows::run_status(state_dir)
    }
    #[cfg(target_os = "macos")]
    {
        amnezia_route_sync::platform::macos::run_status(state_dir)
    }
    #[cfg(target_os = "linux")]
    {
        amnezia_route_sync::platform::linux::run_status(state_dir)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = state_dir;
        Err(amnezia_route_sync::error::AppError::Update(
            "Текущая ОС не поддерживается командой status".to_string(),
        ))
    }
}

fn run_platform_smb(action: SmbCommand) -> Result<()> {
    #[cfg(windows)]
    {
        use amnezia_route_sync::platform::windows::{
            WindowsBackend, run_smb_disable, run_smb_restore, run_smb_status,
        };
        use amnezia_route_sync::sync::PlatformBackend;
        let default_dir = WindowsBackend::new().default_state_dir();
        match action {
            SmbCommand::Status { state_dir } => {
                run_smb_status(state_dir.as_deref().unwrap_or(&default_dir))
            }
            SmbCommand::Disable { state_dir } => {
                run_smb_disable(state_dir.as_deref().unwrap_or(&default_dir))
            }
            SmbCommand::Restore { state_dir } => {
                run_smb_restore(state_dir.as_deref().unwrap_or(&default_dir))
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        match action {
            SmbCommand::Status { .. } => {
                let home = std::env::var_os("HOME")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_default();
                let conf = home.join("Library").join("Preferences").join("nsmb.conf");
                if conf.is_file() {
                    println!(
                        "{}:\n{}",
                        conf.display(),
                        std::fs::read_to_string(&conf)?.trim()
                    );
                } else {
                    println!("{} отсутствует", conf.display());
                }
                Ok(())
            }
            SmbCommand::Disable { .. } => amnezia_route_sync::platform::macos::run_smb_disable(),
            SmbCommand::Restore { .. } => amnezia_route_sync::platform::macos::run_smb_restore(),
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = action;
        println!("Настройка SMB multichannel требуется только на Windows и macOS.");
        Ok(())
    }
}

fn run_platform_guard(action: GuardCommand) -> Result<()> {
    #[cfg(windows)]
    {
        use amnezia_route_sync::platform::windows::wfp::{
            run_guard_apply, run_guard_assert_denied, run_guard_install, run_guard_probe,
            run_guard_remove, run_guard_self_test_watch, run_guard_status, run_guard_uninstall,
            run_guard_validate_config,
        };
        match action {
            GuardCommand::Install {
                vpn_adapter_name,
                plan_only,
            } => run_guard_install(&vpn_adapter_name, plan_only),
            GuardCommand::Uninstall => run_guard_uninstall(),
            GuardCommand::Status => run_guard_status(),
            GuardCommand::Once { config } => run_guard_apply(&config, false),
            GuardCommand::Watch { config } => run_guard_apply(&config, true),
            GuardCommand::Probe { adapter } => run_guard_probe(&adapter),
            GuardCommand::ValidateConfig { config } => run_guard_validate_config(&config),
            GuardCommand::SelfTestWatch => run_guard_self_test_watch(),
            GuardCommand::Remove => run_guard_remove(),
            GuardCommand::AssertDenied => run_guard_assert_denied(),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err(amnezia_route_sync::error::AppError::Guard(
            "Команда guard использует ядерные фильтры Windows Filtering Platform (WFP) и доступна только на Windows."
                .to_string(),
        ))
    }
}

fn run_platform_startup(action: StartupCommand) -> Result<()> {
    #[cfg(windows)]
    {
        use amnezia_route_sync::platform::windows::startup::{
            run_fast_startup, run_fast_startup_install, run_fast_startup_uninstall,
        };
        match action {
            StartupCommand::Install {
                apply_routes_now,
                keep_clients_open,
                disable_app_split,
            } => run_fast_startup_install(apply_routes_now, keep_clients_open, disable_app_split),
            StartupCommand::Uninstall => run_fast_startup_uninstall(),
            StartupCommand::DisableAppSplit => {
                amnezia_route_sync::platform::windows::startup::request_disable_app_split()
            }
            StartupCommand::Run {
                amnezia_exe,
                state_dir,
                max_wait_seconds,
                wired_grace_seconds,
                dry_run,
            } => run_fast_startup(
                amnezia_exe.as_deref(),
                state_dir.as_deref(),
                max_wait_seconds,
                wired_grace_seconds,
                dry_run,
            ),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err(amnezia_route_sync::error::AppError::Update(
            "Команда startup предназначена только для быстрого старта AmneziaVPN в Windows."
                .to_string(),
        ))
    }
}

fn run_platform_probe(action: ProbeCommand) -> Result<u8> {
    #[cfg(windows)]
    {
        match action {
            ProbeCommand::Youtube {
                direct_interface_index,
            } => {
                let ok = amnezia_route_sync::platform::windows::ingest::run_youtube_ingest_probe(
                    direct_interface_index,
                )?;
                Ok(if ok { 0 } else { 2 })
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err(amnezia_route_sync::error::AppError::Update(
            "Проба YouTube RTMPS с привязкой физического интерфейса IP_UNICAST_IF поддерживается на Windows."
                .to_string(),
        ))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("ОШИБКА: {err}");
            ExitCode::from(1)
        }
    }
}
