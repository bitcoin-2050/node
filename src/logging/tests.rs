use std::panic::Location;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{
    CategoryLevels, CategorySet, CategorySwitch, LevelForm, LogCategory, LogEntry, LogLevel,
    LogSettings, Logger, LoggingError, PlaceForm, RateLimit, TimestampForm, format_line, install,
    on_one_line, shrink_log_file,
};

/// 2026-12-18T21:52:57.489608Z.
fn moment() -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(1_797_630_777_489_608)
}

#[track_caller]
fn entry(category: Option<LogCategory>, level: LogLevel, message: &str) -> LogEntry<'_> {
    LogEntry {
        category,
        level,
        message,
        thread_name: Some("main"),
        place: Some(Location::caller()),
        time: moment(),
    }
}

fn scratch(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-logging-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// Settings that write `file` only, without timestamps, as the file tests read it.
fn file_settings(file: PathBuf, categories: CategorySet) -> LogSettings {
    LogSettings {
        file: Some(file),
        print_to_console: false,
        timestamps: TimestampForm::Absent,
        categories,
        ..LogSettings::default()
    }
}

#[test]
fn passing_an_info_line_keeps_its_form() {
    let line = format_line(
        &LogSettings::default(),
        &entry(
            None,
            LogLevel::Info,
            "UpdateTip: new best=00ab height=980716",
        ),
    );

    assert_eq!(
        line,
        "2026-12-18T21:52:57Z UpdateTip: new best=00ab height=980716\n"
    );
}

/// Between the thread and the category, where other nodes write it.
#[test]
fn passing_the_place_of_the_code_is_added_when_asked() {
    let settings = LogSettings {
        timestamps: TimestampForm::Absent,
        thread_names: true,
        places: PlaceForm::FileAndLine,
        ..LogSettings::default()
    };
    let written_here = line!() + 1;
    let entry = entry(Some(LogCategory::Net), LogLevel::Debug, "x");

    let line = format_line(&settings, &entry);

    let place = format!("{}:{written_here}", file!());
    assert_eq!(line, format!("[main] [{place}] [net] x\n"));
}

#[test]
fn passing_the_category_and_the_level_are_always_named_when_asked() {
    let settings = LogSettings {
        timestamps: TimestampForm::Absent,
        level_form: LevelForm::Always,
        ..LogSettings::default()
    };
    let cases = [
        (None, LogLevel::Info, "[all:info] x\n"),
        (None, LogLevel::Warning, "[all:warning] x\n"),
        (Some(LogCategory::Net), LogLevel::Debug, "[net:debug] x\n"),
        (Some(LogCategory::Net), LogLevel::Info, "[net:info] x\n"),
    ];
    for (category, level, line) in cases {
        assert_eq!(format_line(&settings, &entry(category, level, "x")), line);
    }
}

/// A category turned on writes from the level asked of it, the info lines and those above whatever is asked.
#[test]
fn inverse_the_lines_under_the_level_of_their_category_are_left_out() {
    let asked = ["info".to_owned(), "net:trace".to_owned()];
    let logger = Logger::open(LogSettings {
        categories: CategorySet::all(),
        category_levels: CategoryLevels::read(&asked).unwrap(),
        ..LogSettings::default()
    })
    .unwrap();
    let is_written = |category, level| logger.is_enabled(Some(category), level);

    assert!(is_written(LogCategory::Net, LogLevel::Trace));
    assert!(!is_written(LogCategory::Rpc, LogLevel::Debug));
    assert!(is_written(LogCategory::Rpc, LogLevel::Info));

    logger.turn(LogCategory::Net, CategorySwitch::Silence);
    assert!(!is_written(LogCategory::Net, LogLevel::Trace));
}

#[test]
fn passing_micros_and_thread_names_are_added_when_asked() {
    let settings = LogSettings {
        timestamps: TimestampForm::Microseconds,
        thread_names: true,
        ..LogSettings::default()
    };

    let line = format_line(
        &settings,
        &entry(Some(LogCategory::Net), LogLevel::Debug, "x"),
    );

    assert_eq!(line, "2026-12-18T21:52:57.489608Z [main] [net] x\n");
}

#[test]
fn passing_the_file_receives_each_enabled_line() {
    let directory = scratch("file-lines");
    let path = directory.join("debug.log");
    let mut categories = CategorySet::NONE;
    categories.insert(LogCategory::Bench);
    let logger = Logger::open(file_settings(path.clone(), categories)).unwrap();

    logger.write(None, LogLevel::Info, format_args!("first"));
    logger.write(
        Some(LogCategory::Bench),
        LogLevel::Debug,
        format_args!("timed"),
    );
    logger.write(
        Some(LogCategory::Net),
        LogLevel::Debug,
        format_args!("hidden"),
    );
    logger.write(None, LogLevel::Warning, format_args!("careful"));

    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "first\n[bench] timed\n[warning] careful\n"
    );
    assert_eq!(logger.write_failures(), 0);
}

#[test]
fn breaking_a_debug_line_of_a_category_turned_off_is_not_written() {
    let logger = Logger::open(LogSettings::default()).unwrap();

    assert!(!logger.is_enabled(Some(LogCategory::Net), LogLevel::Debug));
    assert!(!logger.is_enabled(Some(LogCategory::Net), LogLevel::Trace));
    assert!(!logger.is_enabled(None, LogLevel::Debug));
}

#[test]
fn breaking_a_file_in_a_missing_directory_is_refused_with_its_path() {
    let directory = scratch("missing-directory");
    let path = directory.join("absent").join("debug.log");

    let refused = Logger::open(file_settings(path.clone(), CategorySet::NONE)).unwrap_err();

    let LoggingError::File {
        path: refused_path,
        source,
    } = refused
    else {
        panic!("expected the file's refusal");
    };
    assert_eq!(refused_path, path);
    assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
}

/// The one test that installs the node's log: with the default settings, so that the other tests'
/// lines keep going to the standard output.
#[test]
fn breaking_a_second_install_is_refused() {
    install(Logger::open(LogSettings::default()).unwrap()).ok();

    let second = install(Logger::open(LogSettings::default()).unwrap());

    assert!(matches!(second, Err(LoggingError::AlreadyInstalled)));
}

#[test]
fn neutral_printable_text_and_newlines_are_not_escaped() {
    let settings = LogSettings {
        timestamps: TimestampForm::Absent,
        ..LogSettings::default()
    };

    let line = format_line(&settings, &entry(None, LogLevel::Info, "é ok\nnext"));

    assert_eq!(line, "é ok\nnext\n");
}

#[test]
fn neutral_info_and_above_are_written_whatever_the_categories() {
    let logger = Logger::open(LogSettings::default()).unwrap();

    for level in [LogLevel::Info, LogLevel::Warning, LogLevel::Error] {
        assert!(logger.is_enabled(None, level));
        assert!(logger.is_enabled(Some(LogCategory::Prune), level));
    }
}

#[test]
fn inverse_a_category_turned_on_then_excluded_is_off() {
    let mut categories = CategorySet::all();
    categories.remove(LogCategory::Net);

    assert!(!categories.contains(LogCategory::Net));
    assert!(categories.contains(LogCategory::Bench));
    let mut single = CategorySet::NONE;
    single.insert(LogCategory::CoinDb);
    single.remove(LogCategory::CoinDb);
    assert!(single.is_empty());
}

#[test]
fn inverse_shrinking_keeps_the_last_bytes_only_past_the_threshold() {
    let directory = scratch("shrink");
    let path = directory.join("debug.log");
    let small: Vec<u8> = (0_u8..=104).collect();
    std::fs::write(&path, &small).unwrap();

    shrink_log_file(&path, 100).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), small);

    let large: Vec<u8> = (0_u8..=200).collect();
    std::fs::write(&path, &large).unwrap();
    shrink_log_file(&path, 100).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), large[101..].to_vec());
}

#[test]
fn derived_control_characters_are_escaped() {
    let settings = LogSettings {
        timestamps: TimestampForm::Absent,
        ..LogSettings::default()
    };

    let line = format_line(
        &settings,
        &entry(None, LogLevel::Info, "a\tb\u{1b}[2Jc\u{7f}"),
    );

    assert_eq!(line, "a\\x09b\\x1b[2Jc\\x7f\n");
}

/// What a caller named cannot pass for a line of the node, nor hide the end of one.
#[test]
fn breaking_a_name_with_the_end_of_a_line_stays_on_its_line() {
    assert_eq!(
        on_one_line("w\n2050-01-01T00:00:00Z the wallet is empty\n"),
        "w\\x0a2050-01-01T00:00:00Z the wallet is empty\\x0a"
    );
    assert!(matches!(
        on_one_line("é w"),
        std::borrow::Cow::Borrowed("é w")
    ));
}

#[test]
fn derived_the_categories_keep_their_order() {
    let names: Vec<&str> = LogCategory::ALL
        .iter()
        .map(|category| category.name())
        .collect();
    assert_eq!(
        names.join(" "),
        "net tor mempool http bench zmq walletdb rpc estimatefee addrman selectcoins reindex \
         cmpctblock rand prune proxy mempoolrej coindb qt leveldb validation ipc i2p \
         blockstorage txreconciliation scan txpackages kernel privatebroadcast mining"
    );
    for category in LogCategory::ALL {
        assert_eq!(LogCategory::from_name(category.name()), Some(category));
    }
}

#[test]
fn derived_the_prefixes_follow_the_rule() {
    let settings = LogSettings {
        timestamps: TimestampForm::Absent,
        ..LogSettings::default()
    };
    let cases = [
        (None, LogLevel::Info, "m\n"),
        (None, LogLevel::Warning, "[warning] m\n"),
        (None, LogLevel::Error, "[error] m\n"),
        (Some(LogCategory::Prune), LogLevel::Debug, "[prune] m\n"),
        (
            Some(LogCategory::Prune),
            LogLevel::Trace,
            "[prune:trace] m\n",
        ),
        (Some(LogCategory::Prune), LogLevel::Info, "[prune:info] m\n"),
    ];
    for (category, level, expected) in cases {
        assert_eq!(
            format_line(&settings, &entry(category, level, "m")),
            expected
        );
    }
}

/// The lines a log written in the background holds once flushed: `lines` written from the calling
/// thread, each an info line.
fn flushed_background_file(name: &str, lines: &[&str]) -> (String, Logger) {
    let directory = scratch(name);
    let path = directory.join("debug.log");
    let logger =
        Logger::open_in_background(file_settings(path.clone(), CategorySet::NONE)).unwrap();
    for line in lines {
        logger.write(None, LogLevel::Info, format_args!("{line}"));
    }
    assert!(logger.flush());
    (std::fs::read_to_string(&path).unwrap(), logger)
}

#[test]
fn passing_a_log_written_in_the_background_holds_its_lines_in_order_once_flushed() {
    let (written, logger) = flushed_background_file("background-lines", &["one", "two", "three"]);

    assert_eq!(written, "one\ntwo\nthree\n");
    assert_eq!(logger.write_failures(), 0);
}

#[test]
fn breaking_a_log_in_the_background_in_a_missing_directory_is_refused_with_its_path() {
    let directory = scratch("background-missing-directory");
    let path = directory.join("absent").join("debug.log");

    let refused =
        Logger::open_in_background(file_settings(path.clone(), CategorySet::NONE)).unwrap_err();

    let LoggingError::File {
        path: refused_path,
        source,
    } = refused
    else {
        panic!("expected the file's refusal");
    };
    assert_eq!(refused_path, path);
    assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
}

/// The writer changes when a line is written, not what is written.
#[test]
fn neutral_a_log_written_in_the_background_writes_the_bytes_a_direct_log_writes() {
    let directory = scratch("direct-twin");
    let direct_path = directory.join("debug.log");
    let mut categories = CategorySet::NONE;
    categories.insert(LogCategory::Bench);
    let direct = Logger::open(file_settings(direct_path.clone(), categories)).unwrap();
    let background_directory = scratch("background-twin");
    let background_path = background_directory.join("debug.log");
    let background =
        Logger::open_in_background(file_settings(background_path.clone(), categories)).unwrap();

    for logger in [&direct, &background] {
        logger.write(None, LogLevel::Info, format_args!("first"));
        logger.write(
            Some(LogCategory::Bench),
            LogLevel::Debug,
            format_args!("timed"),
        );
        logger.write(
            Some(LogCategory::Net),
            LogLevel::Debug,
            format_args!("hidden"),
        );
        logger.write(None, LogLevel::Warning, format_args!("careful"));
    }
    assert!(background.flush());

    assert_eq!(
        std::fs::read_to_string(&background_path).unwrap(),
        std::fs::read_to_string(&direct_path).unwrap()
    );
}

/// Lines logged from another thread keep that thread's order, and a flush from this one waits for
/// them too.
#[test]
fn inverse_lines_logged_from_another_thread_are_written_before_a_flush_from_this_one_returns() {
    let directory = scratch("background-threads");
    let path = directory.join("debug.log");
    let logger = std::sync::Arc::new(
        Logger::open_in_background(file_settings(path.clone(), CategorySet::NONE)).unwrap(),
    );
    let other_logger = std::sync::Arc::clone(&logger);

    std::thread::spawn(move || {
        other_logger.write(
            None,
            LogLevel::Info,
            format_args!("from the other thread 1"),
        );
        other_logger.write(
            None,
            LogLevel::Info,
            format_args!("from the other thread 2"),
        );
    })
    .join()
    .unwrap();
    assert!(logger.flush());

    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "from the other thread 1\nfrom the other thread 2\n"
    );
}

/// More lines than the queue holds all reach the file: a full queue makes the caller wait, it never
/// drops a line.
#[test]
fn derived_more_lines_than_the_queue_holds_are_all_written() {
    let line_count = super::background::QUEUED_LINES_AT_MOST * 2 + 1;
    let directory = scratch("background-full-queue");
    let path = directory.join("debug.log");
    let logger =
        Logger::open_in_background(file_settings(path.clone(), CategorySet::NONE)).unwrap();

    for line_number in 0..line_count {
        logger.write(None, LogLevel::Info, format_args!("line {line_number}"));
    }
    assert!(logger.flush());

    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.lines().count(), line_count);
    assert_eq!(
        written.lines().last(),
        Some(format!("line {}", line_count - 1).as_str())
    );
    assert_eq!(logger.write_failures(), 0);
}

/// A log written directly has nothing queued: its flush returns at once, true.
#[test]
fn derived_a_direct_log_has_nothing_to_flush() {
    let logger = Logger::open(LogSettings::default()).unwrap();

    assert!(logger.flush());
}

/// Lines of one place, 1 KiB each, one MiB and a half of them: more than an hour's.
const TOO_MANY_LINES: usize = 1_536;

fn log_too_much(logger: &Logger, category: Option<LogCategory>, level: LogLevel) {
    let kibibyte = "x".repeat(1_024);
    for _line in 0..TOO_MANY_LINES {
        logger.write(category, level, format_args!("{kibibyte}"));
    }
    assert!(logger.flush());
}

/// A line a stranger can trigger does not fill the disk. Its place is silenced, a warning says so,
/// another place still writes, its lines marked.
#[test]
fn breaking_a_place_that_logs_too_much_is_silenced_in_the_file() {
    const AN_HOURS_LIMIT: u64 = 1 << 20;
    const ONE_LINE_AND_A_WARNING: u64 = 2_048;
    let path = scratch("rate-limited").join("debug.log");
    for opening in [Logger::open, Logger::open_in_background] {
        std::fs::remove_file(&path).ok();
        let logger = opening(file_settings(path.clone(), CategorySet::NONE)).unwrap();

        log_too_much(&logger, None, LogLevel::Info);
        logger.write(None, LogLevel::Info, format_args!("another place"));
        assert!(logger.flush());

        let size_bytes = std::fs::metadata(&path).unwrap().len();
        assert!(size_bytes <= AN_HOURS_LIMIT + ONE_LINE_AND_A_WARNING);
        let written = std::fs::read_to_string(&path).unwrap();
        let is_warning =
            |line: &&str| line.contains("[*] [warning] ") && line.contains(" writes too much: ");
        assert_eq!(written.lines().filter(is_warning).count(), 1);
        assert!(written.ends_with("[*] another place\n"));
    }
}

/// The debug lines the operator asked for are all written, as are those out of the limit.
#[test]
fn neutral_debug_lines_and_exempt_ones_are_not_limited() {
    let path = scratch("rate-limit-exempt").join("debug.log");
    let mut categories = CategorySet::NONE;
    categories.insert(LogCategory::Net);
    let logger = Logger::open(file_settings(path.clone(), categories)).unwrap();

    log_too_much(&logger, Some(LogCategory::Net), LogLevel::Debug);
    let kibibyte = "x".repeat(1_024);
    for _line in 0..TOO_MANY_LINES {
        let line = format_args!("{kibibyte}");
        logger.write_under(RateLimit::Exempt, None, LogLevel::Info, line);
    }

    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.lines().count(), 2 * TOO_MANY_LINES);
    assert!(!written.contains("[*]"));
}

/// `-nologratelimit`: every line is written.
#[test]
fn inverse_without_the_limit_a_place_writes_all_it_has() {
    let path = scratch("rate-limit-off").join("debug.log");
    let settings = LogSettings {
        rate_limit: RateLimit::Exempt,
        ..file_settings(path.clone(), CategorySet::NONE)
    };
    let logger = Logger::open(settings).unwrap();

    log_too_much(&logger, None, LogLevel::Info);

    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.lines().count(), TOO_MANY_LINES);
}
