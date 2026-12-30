use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::bootstrap::DEFAULT_REPO;
use crate::sync::SyncOptions;

#[derive(Debug, Parser)]
#[command(
    name = "amnezia-route-sync",
    version,
    args_conflicts_with_subcommands = true,
    about = "Единый кроссплатформенный сборщик, автообновлятор маршрутов RU Direct и WFP-защитник для AmneziaVPN (Windows, macOS, Linux)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    #[command(flatten)]
    pub sync_flags: SyncArgs,
}

#[derive(Debug, Clone, Args)]
pub struct SyncArgs {
    /// Скачать и проверить список без записи настроек AmneziaVPN
    #[arg(long)]
    pub dry_run: bool,

    /// Использовать компактный список ключевых сервисов (по умолчанию)
    #[arg(long)]
    pub lite: bool,

    /// Использовать полный список вместо Lite
    #[arg(long, conflicts_with = "lite")]
    pub full: bool,

    /// Свой HTTPS-URL или путь к локальному JSON-списку
    #[arg(long)]
    pub source: Option<String>,

    /// Заменить весь список ExceptSites, удалив ручные записи пользователя
    #[arg(long)]
    pub replace_all: bool,

    /// Запретить обновление при запущенной AmneziaVPN вместо откладывания
    #[arg(long)]
    pub no_restart: bool,

    /// Разово разрешить штатную остановку и переподключение активного туннеля AmneziaVPN
    #[arg(long)]
    pub allow_vpn_reconnect: bool,

    /// При --allow-vpn-reconnect не закрывать окно ChatGPT/Codex Desktop
    #[arg(long, visible_alias = "keep-codex-open")]
    pub keep_clients_open: bool,

    /// Не добавлять приватные подсети RFC1918 (10/8, 172.16/12, 192.168/16) на Windows
    #[arg(long)]
    pub no_local_subnets: bool,

    /// Оставлять доменные записи на macOS/Linux (по умолчанию используются только готовые IPv4 CIDR)
    #[arg(long)]
    pub with_domains: bool,

    /// Исключить из VPN только серверы публикации эфира YouTube RTMPS (a/b.rtmps.youtube.com)
    #[arg(long)]
    pub youtube_ingest_direct: bool,

    /// Явный индекс сервера AmneziaVPN для восстановления подключения (-1 = авто)
    #[arg(long, default_value_t = -1, allow_hyphen_values = true)]
    pub server_index: i32,

    /// Время жизни локального DNS-кэша в часах (0 = всегда резолвить заново, до 168 ч)
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u32).range(0..=168))]
    pub dns_cache_hours: u32,

    /// Каталог состояния (по умолчанию %LOCALAPPDATA%\AmneziaRouteSync, ~/Library/Application Support/AmneziaRouteSync или ~/.local/state/amnezia-route-sync)
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Путь к файлу подготовленного плана (сохраняется при --dry-run и применяется без повторного скачивания)
    #[arg(long)]
    pub prepared_plan: Option<PathBuf>,

    /// Только докатить/откатить прерванную транзакцию без загрузки нового списка
    #[arg(long)]
    pub recover_only: bool,

    /// Применить ранее отложенный список deferred-update.json при выключенном VPN
    #[arg(long)]
    pub apply_deferred: bool,
}

impl SyncArgs {
    pub fn to_sync_options(&self) -> SyncOptions {
        SyncOptions {
            dry_run: self.dry_run,
            lite: !self.full,
            source: self.source.clone(),
            replace_all: self.replace_all,
            no_restart: self.no_restart,
            allow_vpn_reconnect: self.allow_vpn_reconnect,
            keep_clients_open: self.keep_clients_open,
            no_local_subnets: self.no_local_subnets,
            with_domains: self.with_domains,
            youtube_ingest_direct: self.youtube_ingest_direct,
            server_index: self.server_index,
            dns_cache_hours: self.dns_cache_hours,
            state_dir: self.state_dir.clone(),
            prepared_plan: self.prepared_plan.clone(),
            recover_only: self.recover_only,
            apply_deferred: self.apply_deferred,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Проверить и обновить маршруты RU Direct в AmneziaVPN (действие по умолчанию)
    Sync(SyncArgs),

    /// Установить бинарник, автообновление по расписанию и защиту SMB multichannel
    Install {
        #[command(flatten)]
        sync: SyncArgs,

        /// Настроить ежедневное расписание 07:30 вместо еженедельного (Windows)
        #[arg(long)]
        daily_fast: bool,
    },

    /// Удалить автообновление, докатить журнал и восстановить SMB multichannel
    Uninstall,

    /// Показать текущее состояние ExceptSites, сессии AmneziaVPN и status.json
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },

    /// Докатить или откатить незавершённую транзакцию обновления настроек
    Recover {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        allow_vpn_reconnect: bool,
    },

    /// Применить отложенный список deferred-update.json, когда VPN ещё не подключён
    ApplyDeferred {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },

    /// Прогнать встроенную самопроверку Qt QVariantMap, CIDR и опционального JSON-списка
    SelfTest {
        #[arg(long)]
        source: Option<String>,
    },

    /// Управление защитой SMB multichannel (чтобы локальные шары не уходили в VPN)
    Smb {
        #[command(subcommand)]
        action: SmbCommand,
    },

    /// Ядерная WFP-защита приложений Claude и ChatGPT/Codex от утечки мимо VPN (Windows)
    Guard {
        #[command(subcommand)]
        action: GuardCommand,
    },

    /// Мгновенный автозапуск AmneziaVPN при входе в Windows без гонки с Ethernet/Wi-Fi
    Startup {
        #[command(subcommand)]
        action: StartupCommand,
    },

    /// Диагностические сетевые пробы без изменения маршрутов и VPN
    Probe {
        #[command(subcommand)]
        action: ProbeCommand,
    },

    /// Проверить каталог сервисов data/services/*.json
    Catalog {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },

    /// Собрать все артефакты dist/* (JSON, TXT, Happ, wg-allowed-ips, manifest, RELEASE_NOTES)
    Build {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        personal: Option<PathBuf>,
        #[arg(long)]
        with_external: bool,
        #[arg(long)]
        no_ips: bool,
        #[arg(long)]
        domain_ips: Option<PathBuf>,
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },

    /// Пересобрать dist во временный каталог и проверить побайтовое совпадение и SHA-256
    VerifyDist {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },

    /// Разрешить домены каталога в российские IPv4 (UDP/53 + DoT/853 + DoH/443 + ленты)
    ResolveDomains {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        asn_table: Option<PathBuf>,
        #[arg(long)]
        no_competitors: bool,
        #[arg(long)]
        with_external: bool,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        dry_run: bool,
    },

    /// Обновить снимок BGP-префиксов data/prefixes.json (Team Cymru + RIPEstat + ленты)
    RefreshPrefixes {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        external: Option<PathBuf>,
        #[arg(long)]
        no_expand: bool,
        #[arg(long)]
        no_competitors: bool,
        #[arg(long)]
        with_external: bool,
        #[arg(long)]
        asn_table: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },

    /// Импортировать и отфильтровать внешние списки через таблицу IP→ASN
    ImportExternal {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        report: Option<PathBuf>,
        #[arg(long)]
        candidates: Option<PathBuf>,
        #[arg(long)]
        asn_table: Option<PathBuf>,
        #[arg(long, default_value_t = 3500)]
        limit: usize,
        #[arg(long)]
        dry_run: bool,
    },

    /// Просканировать публичный репозиторий на приватные IP, пути, UUID, ключи и URI
    PrivacyScan {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },

    /// Разобрать клиентские логи AmneziaVPN (тайминги подключения, ошибки маршрутов, сверка со status.json)
    AnalyzeLog {
        /// Пути к файлам логов (если не указаны — ищутся стандартные логи AmneziaVPN и службы)
        logs: Vec<PathBuf>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        latest_connection: bool,
        /// Разбить журнал по отдельным попыткам подключения (опционально: показать последние N попыток)
        #[arg(long, num_args = 0..=1, default_missing_value = "0")]
        attempts: Option<usize>,
        #[arg(long)]
        state: Option<PathBuf>,
    },

    /// Сгенерировать релизные однофайловые bootstrap-установщики с проверкой SHA-256
    RenderBootstrap {
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        sha256_file: PathBuf,
        #[arg(long, default_value = DEFAULT_REPO)]
        repo: String,
        /// Неизменяемый тег релиза (привязывает URL бинарника к конкретному тегу вместо latest)
        #[arg(long)]
        tag: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SmbCommand {
    /// Показать текущее состояние SMB multichannel
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Отключить SMB multichannel и сохранить прежнее состояние
    Disable {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Восстановить исходное состояние SMB multichannel
    Restore {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum GuardCommand {
    /// Найти приложения Claude/ChatGPT/Codex, проверить ядро и установить постоянную WFP-защиту
    Install {
        #[arg(long, default_value = "AmneziaVPN")]
        vpn_adapter_name: String,
        #[arg(long)]
        plan_only: bool,
    },
    /// Снять WFP-защиту приложений и удалить задачу Планировщика
    Uninstall,
    /// Показать число активных и постоянных WFP-фильтров
    Status,
    /// Однократно применить WFP-конфигурацию из файла programs.txt
    Once { config: PathBuf },
    /// Следить за событиями сетевых интерфейсов и обновлять LUID VPN-интерфейса в WFP
    Watch { config: PathBuf },
    /// Проверить блокировку и разрешение WFP на временных фильтрах текущего процесса
    Probe {
        #[arg(default_value = "AmneziaVPN")]
        adapter: String,
    },
    /// Проверить синтаксис файла конфигурации programs.txt
    ValidateConfig { config: PathBuf },
    /// Прогнать самотест подписки на уведомления интерфейсов и дебаунса
    SelfTestWatch,
    /// Удалить все WFP-фильтры, подслой и провайдера защиты приложений
    Remove,
    /// Внутренняя проверка дочернего процесса для guard probe (ожидает WSAEACCES 10013)
    AssertDenied,
}

#[derive(Debug, Subcommand)]
pub enum StartupCommand {
    /// Настроить быстрый старт сети и мгновенный автозапуск AmneziaVPN при входе в Windows
    Install {
        #[arg(long)]
        apply_routes_now: bool,
        #[arg(long, visible_alias = "keep-codex-open")]
        keep_clients_open: bool,
        /// Явно отключить appsSplitTunnelingEnabled (обход зависания mullvad-split-tunnel.sys / Issue #1996)
        #[arg(long)]
        disable_app_split: bool,
    },
    /// Удалить задачу быстрого автозапуска AmneziaVPN-FastAutostart
    Uninstall,
    /// Отключить исключения программ, сохранив список. При активной Amnezia отложить до startup run
    DisableAppSplit,
    /// Применить отложенные изменения, запустить AmneziaVPN и проверить автоподключение
    Run {
        #[arg(long)]
        amnezia_exe: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 12)]
        max_wait_seconds: u64,
        #[arg(long, default_value_t = 3)]
        wired_grace_seconds: u64,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProbeCommand {
    /// Проверить доступность a/b.rtmps.youtube.com:443 (TCP + TLS + RTMP C0/C1/S0/S1/C2/S2) напрямую и через систему
    Youtube {
        #[arg(long, default_value_t = 0)]
        direct_interface_index: u32,
    },
}
