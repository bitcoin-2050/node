//! The node's log, one line per event: the time, the category or the level when there is one, the
//! text.

use std::borrow::Cow;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050_utxo_store::held_files;

use crate::clock::Instant;
use crate::http_date::civil_from_days;

use background::{BackgroundWriter, LineOutput, OutputLine};
use rate_limit::{LineFate, MAX_BYTES_PER_WINDOW, RateLimiter, SilencedPlace, WINDOW};

mod background;
mod console;
mod levels;
mod rate_limit;

pub use console::{print, print_error_line, warn_at_the_start};
pub use levels::{CategoryLevels, LevelRefusal};
pub use rate_limit::RateLimit;

/// The defaults.
pub const DEFAULT_LOG_TIMESTAMPS: bool = true;
/// Whether the times of the log carry their microseconds.
pub const DEFAULT_LOG_TIME_MICROS: bool = false;
/// Whether each line of the log names its thread.
pub const DEFAULT_LOG_THREAD_NAMES: bool = false;
/// `-printtoconsole` without `-daemon`.
pub const DEFAULT_PRINT_TO_CONSOLE: bool = true;
/// Whether a place of the code that logs too much is silenced for a while.
pub const DEFAULT_LOG_RATE_LIMIT: RateLimit = RateLimit::Applies;
/// The log file name.
pub const DEFAULT_LOG_FILE_NAME: &str = "debug.log";
/// What `-shrinkdebugfile` keeps of the end of the file.
pub const RECENT_LOG_HISTORY_BYTES: u64 = 10_000_000;
/// Seconds in a day, minute and hour, for the timestamp.
const SECONDS_PER_DAY: u64 = 86_400;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_MINUTE: u64 = 60;
/// The highest byte the escaping leaves as it is below the printable range: none; the newline is
/// the one control character kept.
const FIRST_PRINTABLE_BYTE: u8 = 0x20;
/// `DEL`.
const DELETE_BYTE: u8 = 0x7f;
/// What starts every line while a place is silenced: a reader of the file then knows that lines are
/// missing.
const SUPPRESSION_MARK: &str = "[*] ";
/// The radix of an escaped character's two digits.
const HEX_RADIX: u32 = 16;

/// How serious a line is (`BCLog::Level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// The finest detail of a category.
    Trace,
    /// The detail of a category, written when `-debug` turns it on.
    Debug,
    /// What an operator follows, always written.
    Info,
    /// Something wrong that the node goes on with.
    Warning,
    /// Something wrong that stops what was being done.
    Error,
}

impl LogLevel {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warning => "warning",
            LogLevel::Error => "error",
        }
    }
}

/// The debug categories, with the names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "each variant is the category of the same name")]
pub enum LogCategory {
    Net,
    Tor,
    Mempool,
    Http,
    Bench,
    Zmq,
    WalletDb,
    Rpc,
    EstimateFee,
    AddrMan,
    SelectCoins,
    Reindex,
    CmpctBlock,
    Rand,
    Prune,
    Proxy,
    MempoolRej,
    CoinDb,
    QtInterface,
    Leveldb,
    Validation,
    Ipc,
    I2p,
    BlockStorage,
    TxReconciliation,
    Scan,
    TxPackages,
    Kernel,
    PrivateBroadcast,
    Mining,
}

impl LogCategory {
    /// Every category.
    pub const ALL: [LogCategory; 30] = [
        LogCategory::Net,
        LogCategory::Tor,
        LogCategory::Mempool,
        LogCategory::Http,
        LogCategory::Bench,
        LogCategory::Zmq,
        LogCategory::WalletDb,
        LogCategory::Rpc,
        LogCategory::EstimateFee,
        LogCategory::AddrMan,
        LogCategory::SelectCoins,
        LogCategory::Reindex,
        LogCategory::CmpctBlock,
        LogCategory::Rand,
        LogCategory::Prune,
        LogCategory::Proxy,
        LogCategory::MempoolRej,
        LogCategory::CoinDb,
        LogCategory::QtInterface,
        LogCategory::Leveldb,
        LogCategory::Validation,
        LogCategory::Ipc,
        LogCategory::I2p,
        LogCategory::BlockStorage,
        LogCategory::TxReconciliation,
        LogCategory::Scan,
        LogCategory::TxPackages,
        LogCategory::Kernel,
        LogCategory::PrivateBroadcast,
        LogCategory::Mining,
    ];

    /// The name of the category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            LogCategory::Net => "net",
            LogCategory::Tor => "tor",
            LogCategory::Mempool => "mempool",
            LogCategory::Http => "http",
            LogCategory::Bench => "bench",
            LogCategory::Zmq => "zmq",
            LogCategory::WalletDb => "walletdb",
            LogCategory::Rpc => "rpc",
            LogCategory::EstimateFee => "estimatefee",
            LogCategory::AddrMan => "addrman",
            LogCategory::SelectCoins => "selectcoins",
            LogCategory::Reindex => "reindex",
            LogCategory::CmpctBlock => "cmpctblock",
            LogCategory::Rand => "rand",
            LogCategory::Prune => "prune",
            LogCategory::Proxy => "proxy",
            LogCategory::MempoolRej => "mempoolrej",
            LogCategory::CoinDb => "coindb",
            LogCategory::QtInterface => "qt",
            LogCategory::Leveldb => "leveldb",
            LogCategory::Validation => "validation",
            LogCategory::Ipc => "ipc",
            LogCategory::I2p => "i2p",
            LogCategory::BlockStorage => "blockstorage",
            LogCategory::TxReconciliation => "txreconciliation",
            LogCategory::Scan => "scan",
            LogCategory::TxPackages => "txpackages",
            LogCategory::Kernel => "kernel",
            LogCategory::PrivateBroadcast => "privatebroadcast",
            LogCategory::Mining => "mining",
        }
    }

    /// Every category, by its name.
    #[must_use]
    pub fn in_alphabetical_order() -> [LogCategory; 30] {
        let mut categories = LogCategory::ALL;
        categories.sort_unstable_by_key(|category| category.name());
        categories
    }

    /// The category the node names `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<LogCategory> {
        LogCategory::ALL
            .into_iter()
            .find(|category| category.name() == name)
    }

    /// Its bit in a [`CategorySet`]: its place in [`LogCategory::ALL`].
    fn bit(self) -> u64 {
        let position = LogCategory::ALL
            .iter()
            .position(|category| *category == self)
            .unwrap_or(0);
        1_u64 << position
    }
}

/// The categories whose debug lines are written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CategorySet {
    bits: u64,
}

impl CategorySet {
    pub const NONE: CategorySet = CategorySet { bits: 0 };

    /// Every category (`-debug`, `-debug=1`, `-debug=all`).
    #[must_use]
    pub fn all() -> CategorySet {
        let mut set = CategorySet::NONE;
        for category in LogCategory::ALL {
            set.insert(category);
        }
        set
    }

    /// Turns `category` on.
    pub fn insert(&mut self, category: LogCategory) {
        self.bits |= category.bit();
    }

    /// Turns `category` off (`-debugexclude`).
    pub fn remove(&mut self, category: LogCategory) {
        self.bits &= !category.bit();
    }

    /// Whether `category` is on.
    #[must_use]
    pub fn contains(self, category: LogCategory) -> bool {
        self.bits & category.bit() != 0
    }

    /// Whether no category is on.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.bits == 0
    }
}

/// What is done of a category while the node runs (`logging`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategorySwitch {
    Enable,
    Silence,
}

/// How a line starts with its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampForm {
    /// No time (`-nologtimestamps`).
    Absent,
    /// To the second, the default.
    Seconds,
    /// To the microsecond (`-logtimemicros`).
    Microseconds,
}

/// Whether a line names the place of the code that wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceForm {
    Absent,
    /// Its file and its line (`-logsourcelocations`).
    FileAndLine,
}

/// Whether a line names its category and its level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelForm {
    /// When they say more than what most lines are: an info line without a category, a debug line with one.
    Unusual,
    /// `-loglevelalways`.
    Always,
}

/// How a line about a peer names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerForm {
    Number,
    /// With the address it is reached at (`-logips`): who reads the log then knows who talks to this node.
    NumberAndAddress,
}

/// How the log is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSettings {
    /// The file appended to; `None` with `-nodebuglogfile`.
    pub file: Option<PathBuf>,
    /// Whether lines go to the standard output too (`-printtoconsole`).
    pub print_to_console: bool,
    /// How lines start with the time (`-logtimestamps`, `-logtimemicros`).
    pub timestamps: TimestampForm,
    /// Whether lines name their thread (`-logthreadnames`).
    pub thread_names: bool,
    /// Whether lines name the place of the code that wrote them.
    pub places: PlaceForm,
    /// Whether lines name their category and their level.
    pub level_form: LevelForm,
    /// How the lines about a peer name it.
    pub peers: PeerForm,
    /// The categories whose debug and trace lines are written (`-debug`, `-debugexclude`).
    pub categories: CategorySet,
    /// From which level they are.
    pub category_levels: CategoryLevels,
    /// Whether the file is cut to its last 10 MB at start (`-shrinkdebugfile`, on by default when
    /// no category is on).
    pub shrink_at_start: bool,
    /// Whether each place of the code is held to a limit of the file an hour (`-logratelimit`,
    /// module `logging::rate_limit`).
    pub rate_limit: RateLimit,
}

impl Default for LogSettings {
    /// The standard output only, with timestamps, no category: the form of the lines written before
    /// the log is installed, and in the tests.
    fn default() -> LogSettings {
        LogSettings {
            file: None,
            print_to_console: true,
            timestamps: TimestampForm::Seconds,
            thread_names: false,
            places: PlaceForm::Absent,
            level_form: LevelForm::Unusual,
            peers: PeerForm::Number,
            categories: CategorySet::NONE,
            category_levels: CategoryLevels::default(),
            shrink_at_start: false,
            rate_limit: DEFAULT_LOG_RATE_LIMIT,
        }
    }
}

/// One line before it is written.
#[derive(Debug, Clone, Copy)]
pub struct LogEntry<'entry> {
    /// Its category, if any.
    pub category: Option<LogCategory>,
    pub level: LogLevel,
    /// What it says.
    pub message: &'entry str,
    /// The thread it comes from.
    pub thread_name: Option<&'entry str>,
    /// The place of the code it comes from.
    pub place: Option<&'entry Location<'entry>>,
    /// When.
    pub time: SystemTime,
}

/// Why the log could not be opened.
#[derive(Debug)]
pub enum LoggingError {
    /// The file could not be opened, read or shrunk.
    File {
        /// The file.
        path: PathBuf,
        /// The system's error.
        source: io::Error,
    },
    /// A log is installed already.
    AlreadyInstalled,
    /// The log's writer thread could not start.
    WriterThread {
        /// The system's error.
        source: io::Error,
    },
}

impl fmt::Display for LoggingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoggingError::File { path, source } => {
                write!(formatter, "log file {}: {source}", path.display())
            }
            LoggingError::AlreadyInstalled => formatter.write_str("the log is installed already"),
            LoggingError::WriterThread { source } => {
                write!(
                    formatter,
                    "the log's writer thread could not start: {source}"
                )
            }
        }
    }
}

impl std::error::Error for LoggingError {}

/// `2026-12-18T21:52:57Z` for `seconds` since 1970.
#[must_use]
pub(crate) fn iso8601_date_time(seconds: u64) -> String {
    let (year, month, day) = civil_from_days(seconds / SECONDS_PER_DAY);
    let seconds_of_day = seconds % SECONDS_PER_DAY;
    let hours = seconds_of_day / SECONDS_PER_HOUR;
    let minutes = seconds_of_day % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
    let remaining_seconds = seconds_of_day % SECONDS_PER_MINUTE;
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{remaining_seconds:02}Z")
}

/// `2026-12-18T21:52:57.012345Z` for `since_epoch`.
#[must_use]
pub(crate) fn iso8601_with_micros(since_epoch: Duration) -> String {
    let to_the_second = iso8601_date_time(since_epoch.as_secs());
    let without_zone = to_the_second.trim_end_matches('Z');
    format!("{without_zone}.{:06}Z", since_epoch.subsec_micros())
}

/// The line's time, with microseconds when asked.
fn timestamp_text(time: SystemTime, with_micros: bool) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut text = if with_micros {
        iso8601_with_micros(since_epoch)
    } else {
        iso8601_date_time(since_epoch.as_secs())
    };
    if let Some(set_seconds) = crate::clock::time_set_by_hand() {
        text.push_str(" (mocktime: ");
        text.push_str(&iso8601_date_time(u64::from(set_seconds)));
        text.push(')');
    }
    text
}

/// Nothing for an info line without category, `[category]` for a debug line, `[category:level]`
/// otherwise, `[level]` without category; always `[category:level]` when `form` asks for it, a line without a category being of
/// them all.
fn level_prefix(form: LevelForm, category: Option<LogCategory>, level: LogLevel) -> String {
    if form == LevelForm::Always {
        let category = category.map_or("all", LogCategory::name);
        return format!("[{category}:{}] ", level.name());
    }
    match (category, level) {
        (None, LogLevel::Info) => String::new(),
        (None, other) => format!("[{}] ", other.name()),
        (Some(category), LogLevel::Debug) => format!("[{}] ", category.name()),
        (Some(category), other) => format!("[{}:{}] ", category.name(), other.name()),
    }
}

/// `text`, which somebody else chose, with its ends of lines written as the other control characters are: what follows one could pass for a line that the
/// node wrote.
pub(crate) fn on_one_line(text: &str) -> Cow<'_, str> {
    if text.contains('\n') {
        Cow::Owned(text.replace('\n', "\\x0a"))
    } else {
        Cow::Borrowed(text)
    }
}

/// Every control character but the newline, and `DEL`, as `\x` and two hexadecimal digits.
pub(crate) fn escape_message(message: &str) -> String {
    let mut escaped = String::with_capacity(message.len());
    for character in message.chars() {
        let is_control = character != '\n'
            && (u32::from(character) < u32::from(FIRST_PRINTABLE_BYTE)
                || u32::from(character) == u32::from(DELETE_BYTE));
        if is_control {
            let code = u32::from(character);
            escaped.push_str("\\x");
            escaped.push(char::from_digit(code / HEX_RADIX, HEX_RADIX).unwrap_or('0'));
            escaped.push(char::from_digit(code % HEX_RADIX, HEX_RADIX).unwrap_or('0'));
        } else {
            escaped.push(character);
        }
    }
    escaped
}

/// The line `entry` makes under `settings`, its newline included (`Logger::Format`).
#[must_use]
pub fn format_line(settings: &LogSettings, entry: &LogEntry<'_>) -> String {
    let mut line = String::new();
    match settings.timestamps {
        TimestampForm::Absent => {}
        TimestampForm::Seconds => {
            line.push_str(&timestamp_text(entry.time, false));
            line.push(' ');
        }
        TimestampForm::Microseconds => {
            line.push_str(&timestamp_text(entry.time, true));
            line.push(' ');
        }
    }
    if settings.thread_names {
        line.push('[');
        line.push_str(entry.thread_name.unwrap_or("unknown"));
        line.push_str("] ");
    }
    if let (PlaceForm::FileAndLine, Some(place)) = (settings.places, entry.place) {
        for part in ["[", place.file(), ":", &place.line().to_string(), "] "] {
            line.push_str(part);
        }
    }
    line.push_str(&level_prefix(
        settings.level_form,
        entry.category,
        entry.level,
    ));
    line.push_str(&escape_message(entry.message));
    if !line.ends_with('\n') {
        line.push('\n');
    }
    line
}

/// Cuts the file at `path` to its last `kept_bytes` once it is more than 10 % above them; a missing
/// file is left missing.
///
/// # Errors
///
/// The system's error when the file cannot be read or rewritten.
pub fn shrink_log_file(path: &Path, kept_bytes: u64) -> io::Result<()> {
    let size_bytes = match std::fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let threshold_bytes = kept_bytes / 10 * 11;
    if size_bytes <= threshold_bytes {
        return Ok(());
    }
    let mut file = held_files::open(path)?;
    file.seek(SeekFrom::Start(size_bytes - kept_bytes))?;
    let mut kept = Vec::new();
    file.read_to_end(&mut kept)?;
    held_files::write(path, kept)
}

/// The log: its settings, and where its lines go.
#[derive(Debug)]
pub struct Logger {
    settings: LogSettings,
    /// The bits of the categories turned on now.
    enabled_categories: AtomicU64,
    sink: LineSink,
    write_failures: Arc<AtomicU64>,
    /// `None` with `-nologratelimit`.
    rate_limiter: Option<Mutex<RateLimiter>>,
}

/// How a line reaches the file and the standard output.
#[derive(Debug)]
enum LineSink {
    /// Written by the thread that logs it, before it goes on.
    Direct(Mutex<LineOutput>),
    /// Queued for the log's writer thread (module `logging::background`).
    Background(BackgroundWriter),
}

impl Logger {
    /// The log `settings` ask for, its file shrunk first if asked, then opened to append; each line
    /// is written by the thread that logs it.
    ///
    /// # Errors
    ///
    /// [`LoggingError::File`] when the file cannot be shrunk or opened.
    pub fn open(settings: LogSettings) -> Result<Logger, LoggingError> {
        let write_failures = Arc::new(AtomicU64::new(0));
        let output = output_of(&settings, Arc::clone(&write_failures))?;
        Ok(Logger::over(
            settings,
            LineSink::Direct(Mutex::new(output)),
            write_failures,
        ))
    }

    /// [`Logger::open`], each line queued for the log's writer thread instead (module
    /// `logging::background`): the node's log, so that no thread of the tip path waits for the file
    /// system.
    ///
    /// # Errors
    ///
    /// [`LoggingError::File`] when the file cannot be shrunk or opened;
    /// [`LoggingError::WriterThread`] when the thread cannot start.
    pub fn open_in_background(settings: LogSettings) -> Result<Logger, LoggingError> {
        let write_failures = Arc::new(AtomicU64::new(0));
        let output = output_of(&settings, Arc::clone(&write_failures))?;
        let writer = BackgroundWriter::start(output)
            .map_err(|source| LoggingError::WriterThread { source })?;
        Ok(Logger::over(
            settings,
            LineSink::Background(writer),
            write_failures,
        ))
    }

    fn over(settings: LogSettings, sink: LineSink, write_failures: Arc<AtomicU64>) -> Logger {
        let rate_limiter = match settings.rate_limit {
            RateLimit::Applies => Some(Mutex::new(RateLimiter::new(Instant::now()))),
            RateLimit::Exempt => None,
        };
        Logger {
            enabled_categories: AtomicU64::new(settings.categories.bits),
            settings,
            sink,
            write_failures,
            rate_limiter,
        }
    }

    /// The settings it writes under.
    #[must_use]
    pub fn settings(&self) -> &LogSettings {
        &self.settings
    }

    /// Whether a line of `category` at `level` is written: info and above always, debug and trace
    /// for the categories turned on, from the level asked of each.
    #[must_use]
    pub fn is_enabled(&self, category: Option<LogCategory>, level: LogLevel) -> bool {
        if level >= LogLevel::Info {
            return true;
        }
        category.is_some_and(|category| {
            self.categories().contains(category)
                && level >= self.settings.category_levels.lowest_of(category)
        })
    }

    /// The categories turned on now: those of the settings, then what was changed since.
    #[must_use]
    pub fn categories(&self) -> CategorySet {
        CategorySet {
            bits: self.enabled_categories.load(Ordering::Relaxed),
        }
    }

    /// Turns `category` on, or off.
    pub fn turn(&self, category: LogCategory, switch: CategorySwitch) {
        match switch {
            CategorySwitch::Enable => {
                self.enabled_categories
                    .fetch_or(category.bit(), Ordering::Relaxed);
            }
            CategorySwitch::Silence => {
                self.enabled_categories
                    .fetch_and(!category.bit(), Ordering::Relaxed);
            }
        }
    }

    /// Writes one line, if enabled, under the limit of the place that logs it unless it is a debug
    /// or trace line.
    #[track_caller]
    pub fn write(
        &self,
        category: Option<LogCategory>,
        level: LogLevel,
        message: fmt::Arguments<'_>,
    ) {
        let limit = if level >= LogLevel::Info {
            RateLimit::Applies
        } else {
            RateLimit::Exempt
        };
        self.write_under(limit, category, level, message);
    }

    /// [`Logger::write`], `limit` chosen by the caller.
    #[track_caller]
    pub fn write_under(
        &self,
        limit: RateLimit,
        category: Option<LogCategory>,
        level: LogLevel,
        message: fmt::Arguments<'_>,
    ) {
        if !self.is_enabled(category, level) {
            return;
        }
        let line = self.line_now(Location::caller(), category, level, message);
        let is_of_a_category = category.is_some();
        let Some(rate_limiter) = &self.rate_limiter else {
            self.append(OutputLine {
                is_of_a_category,
                ..OutputLine::everywhere(line)
            });
            return;
        };
        // Held while the lines are queued: a place's last line and its warning stay together.
        let mut limiter = rate_limiter.lock().unwrap_or_else(PoisonError::into_inner);
        for silenced in limiter.start_window_if_over(Instant::now()) {
            self.append(OutputLine::everywhere(self.restart_warning(&silenced)));
        }
        let fate = match limit {
            RateLimit::Applies => {
                let line_bytes = u64::try_from(line.len()).unwrap_or(u64::MAX);
                limiter.consume(Location::caller(), line_bytes)
            }
            RateLimit::Exempt => LineFate::Written,
        };
        if fate == LineFate::LastWritten {
            let warning = self.suppression_warning(Location::caller());
            self.append(OutputLine::everywhere(format!(
                "{SUPPRESSION_MARK}{warning}"
            )));
        }
        let line = if limiter.is_silencing() {
            format!("{SUPPRESSION_MARK}{line}")
        } else {
            line
        };
        self.append(OutputLine {
            text: line,
            goes_to_file: fate != LineFate::Suppressed,
            is_of_a_category,
        });
    }

    /// The warning before a place's last line.
    fn suppression_warning(&self, place: &Location<'_>) -> String {
        self.line_now(
            place,
            None,
            LogLevel::Warning,
            format_args!(
                "{}:{} writes too much: more than {MAX_BYTES_PER_WINDOW} bytes in {}s. Its lines stay out of the file until that time is over, and still go to the screen. The last one follows.",
                place.file(),
                place.line(),
                WINDOW.as_secs()
            ),
        )
    }

    /// The warning once a place may write again.
    fn restart_warning(&self, silenced: &SilencedPlace) -> String {
        self.line_now(
            silenced.place,
            None,
            LogLevel::Warning,
            format_args!(
                "{}:{} writes in the file again: {} bytes of its lines stayed out, in {}s.",
                silenced.place.file(),
                silenced.place.line(),
                silenced.dropped_bytes,
                WINDOW.as_secs()
            ),
        )
    }

    /// The line of `message`, logged now by this thread.
    fn line_now(
        &self,
        place: &Location<'_>,
        category: Option<LogCategory>,
        level: LogLevel,
        message: fmt::Arguments<'_>,
    ) -> String {
        let text = message.to_string();
        let current = std::thread::current();
        let entry = LogEntry {
            category,
            level,
            message: &text,
            thread_name: current.name(),
            place: Some(place),
            time: SystemTime::now(),
        };
        format_line(&self.settings, &entry)
    }

    /// Hands `line` to the file and the standard output: written at once, or queued for the writer
    /// thread.
    fn append(&self, line: OutputLine) {
        match &self.sink {
            LineSink::Direct(output) => {
                let mut output = output.lock().unwrap_or_else(PoisonError::into_inner);
                output.write_line(&line);
            }
            LineSink::Background(writer) => {
                if writer.queue(line) {
                    return;
                }
                let earlier_failures = self.write_failures.fetch_add(1, Ordering::Relaxed);
                if earlier_failures == 0 {
                    print_error_line("the log's writer thread stopped: its lines are lost");
                }
            }
        }
    }

    /// Waits until every line logged before is written, a few seconds at most; whether they were. A
    /// log written directly has nothing waiting.
    pub fn flush(&self) -> bool {
        match &self.sink {
            LineSink::Direct(_) => true,
            LineSink::Background(writer) => writer.flush(),
        }
    }

    /// The writes to the file that failed.
    #[must_use]
    pub fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }
}

/// Where `settings` send the lines: the file, shrunk first if asked, then opened to append, and the
/// standard output if asked.
fn output_of(
    settings: &LogSettings,
    write_failures: Arc<AtomicU64>,
) -> Result<LineOutput, LoggingError> {
    let file = match &settings.file {
        Some(path) => Some(open_log_file(path, settings.shrink_at_start)?),
        None => None,
    };
    Ok(LineOutput::new(
        file,
        settings.print_to_console,
        write_failures,
    ))
}

fn open_log_file(path: &Path, shrink_at_start: bool) -> Result<File, LoggingError> {
    let file_error = |source: io::Error| LoggingError::File {
        path: path.to_path_buf(),
        source,
    };
    if shrink_at_start {
        shrink_log_file(path, RECENT_LOG_HISTORY_BYTES).map_err(file_error)?;
    }
    held_files::open_with(OpenOptions::new().create(true).append(true), path).map_err(file_error)
}

/// The node's log, once installed.
static LOG: OnceLock<Logger> = OnceLock::new();

/// Installs `logger` as the node's log, once, at start.
///
/// # Errors
///
/// [`LoggingError::AlreadyInstalled`] the second time.
pub fn install(logger: Logger) -> Result<(), LoggingError> {
    LOG.set(logger)
        .map_err(|_already| LoggingError::AlreadyInstalled)
}

/// Whether the lines about a peer give its address (`-logips`).
#[must_use]
pub fn gives_peer_addresses() -> bool {
    let is_asked = |logger: &Logger| logger.settings.peers == PeerForm::NumberAndAddress;
    LOG.get().is_some_and(is_asked)
}

/// Waits until every line logged before is in the node's log, a few seconds at most.
pub fn flush() {
    let Some(logger) = LOG.get() else {
        return;
    };
    if !logger.flush() {
        print_error_line("the log's last lines could not be written before the stop");
    }
}

/// Waits until what was logged before is in the file, while the debug lines of some category are written: whoever watches the
/// node that closely looks for a line as soon as the answer to a call is there. The log of every day makes nobody wait.
pub fn catch_up_with_whoever_watches() {
    if enabled_categories() == CategorySet::NONE {
        return;
    }
    if let Some(logger) = LOG.get() {
        // The lines come all the same when the disk is stuck: the answer leaves without them.
        let _are_written = logger.flush();
    }
}

/// The categories whose debug lines the log of the program writes now.
#[must_use]
pub fn enabled_categories() -> CategorySet {
    LOG.get().map_or(CategorySet::NONE, Logger::categories)
}

/// Turns `category` on, or off, in the log of the program.
pub fn turn_category(category: LogCategory, switch: CategorySwitch) {
    if let Some(logger) = LOG.get() {
        logger.turn(category, switch);
    }
}

/// Whether a line of `category` at `level` would be written: the default log writes info and above
/// only.
#[must_use]
pub fn is_logging(category: Option<LogCategory>, level: LogLevel) -> bool {
    match LOG.get() {
        Some(logger) => logger.is_enabled(category, level),
        None => level >= LogLevel::Info,
    }
}

/// Writes one line to the node's log, or, before it is installed, to the standard output in the
/// default form. The macros call it.
#[track_caller]
pub fn log(category: Option<LogCategory>, level: LogLevel, message: fmt::Arguments<'_>) {
    if let Some(logger) = LOG.get() {
        logger.write(category, level, message);
        return;
    }
    if level < LogLevel::Info {
        return;
    }
    let text = message.to_string();
    let entry = LogEntry {
        category,
        level,
        message: &text,
        thread_name: None,
        place: Some(Location::caller()),
        time: SystemTime::now(),
    };
    print(&format_line(&LogSettings::default(), &entry));
}

/// [`log`] at the info level, out of the file's rate limit.
#[track_caller]
pub fn log_unlimited(message: fmt::Arguments<'_>) {
    match LOG.get() {
        Some(logger) => logger.write_under(RateLimit::Exempt, None, LogLevel::Info, message),
        None => log(None, LogLevel::Info, message),
    }
}

/// An info line: always written.
#[macro_export]
macro_rules! log_info {
    ($($argument:tt)*) => {
        $crate::logging::log(None, $crate::logging::LogLevel::Info, format_args!($($argument)*))
    };
}

/// An info line out of the file's rate limit: for a line no stranger can trigger for free.
#[macro_export]
macro_rules! log_info_unlimited {
    ($($argument:tt)*) => {
        $crate::logging::log_unlimited(format_args!($($argument)*))
    };
}

/// A warning: always written, `[warning]` first.
#[macro_export]
macro_rules! log_warning {
    ($($argument:tt)*) => {
        $crate::logging::log(None, $crate::logging::LogLevel::Warning, format_args!($($argument)*))
    };
}

/// An error: always written, `[error]` first.
#[macro_export]
macro_rules! log_error {
    ($($argument:tt)*) => {
        $crate::logging::log(None, $crate::logging::LogLevel::Error, format_args!($($argument)*))
    };
}

/// A debug line of a category, written when `-debug` turns it on; its message is not even formatted
/// otherwise.
#[macro_export]
macro_rules! log_debug {
    ($category:expr, $($argument:tt)*) => {
        if $crate::logging::is_logging(Some($category), $crate::logging::LogLevel::Debug) {
            $crate::logging::log(Some($category), $crate::logging::LogLevel::Debug, format_args!($($argument)*));
        }
    };
}

/// A trace line of a category.
#[macro_export]
macro_rules! log_trace {
    ($category:expr, $($argument:tt)*) => {
        if $crate::logging::is_logging(Some($category), $crate::logging::LogLevel::Trace) {
            $crate::logging::log(Some($category), $crate::logging::LogLevel::Trace, format_args!($($argument)*));
        }
    };
}

#[cfg(test)]
mod tests;
