//! CLI entrypoint for `ziptide-tui` (also invoked seamlessly via `ziptide browse`).

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use ziptide_tui::app::App;
use ziptide_tui::engine::ZiptideEngine;
use ziptide_tui::ui;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "Ziptide TUI {VERSION} — keyboard-first, zero-network terminal archive manager\n\
         \n\
         USAGE:\n\
           ziptide-tui [OPTIONS] [ARCHIVE_OR_DIR]\n\
           ziptide-tui --diff <ARCHIVE_OLD> <ARCHIVE_NEW>\n\
           ziptide browse [ARCHIVE_OR_DIR]\n\
         \n\
         OPTIONS:\n\
           --engine <PATH>    Explicit path to local ziptide / ZiptideC binary\n\
           --diff <A> <B>     Compare two archives (added / removed / modified entries)\n\
           -V, --version      Print version and exit\n\
           -h, --help         Print this help message and exit\n\
         \n\
         KEYBINDINGS:\n\
           j/k move   l/Enter open   h/Bksp up   Space select   / fuzzy filter\n\
           x extract  a compress     t test      c checksums    S risks   p policy   ? help   q quit"
    );
}

struct CliArgs {
    engine: Option<PathBuf>,
    target: Option<PathBuf>,
    diff: Option<(PathBuf, PathBuf)>,
    show_version: bool,
    show_help: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1);
    let mut parsed = CliArgs {
        engine: None,
        target: None,
        diff: None,
        show_version: false,
        show_help: false,
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => parsed.show_help = true,
            "-V" | "--version" => parsed.show_version = true,
            "--engine" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--engine requires a path argument".to_string())?;
                parsed.engine = Some(PathBuf::from(p));
            }
            "--diff" => {
                let a = args
                    .next()
                    .ok_or_else(|| "--diff requires two archive paths".to_string())?;
                let b = args
                    .next()
                    .ok_or_else(|| "--diff requires two archive paths".to_string())?;
                parsed.diff = Some((PathBuf::from(a), PathBuf::from(b)));
            }
            "--" => {
                if let Some(p) = args.next() {
                    parsed.target = Some(PathBuf::from(p));
                }
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown option: {other} (try --help)"));
            }
            path => {
                if parsed.target.is_none() {
                    parsed.target = Some(PathBuf::from(path));
                } else {
                    return Err(format!("Unexpected extra argument: {path}"));
                }
            }
        }
    }

    Ok(parsed)
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen);
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("ziptide-tui: {err}");
            return ExitCode::from(2);
        }
    };

    if cli.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if cli.show_version {
        println!("ziptide-tui {VERSION}");
        return ExitCode::SUCCESS;
    }

    let engine = match ZiptideEngine::discover(cli.engine.as_deref()) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("ziptide-tui: {err}");
            return ExitCode::from(1);
        }
    };

    let mut app = App::new(engine);
    if let Some((left, right)) = &cli.diff {
        if let Err(err) = app.open_diff(left, right) {
            eprintln!("ziptide-tui: {err}");
            return ExitCode::from(1);
        }
    } else if let Some(target) = &cli.target {
        app.open_initial_path(target);
    }

    // Ensure terminal state is always restored even if an unexpected panic occurs
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        orig_hook(info);
    }));

    if let Err(err) = enable_raw_mode() {
        eprintln!("ziptide-tui: failed to enable raw terminal mode: {err}");
        return ExitCode::from(1);
    }

    let mut stdout = io::stdout();
    if let Err(err) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        eprintln!("ziptide-tui: failed to enter alternate screen: {err}");
        return ExitCode::from(1);
    }

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(err) => {
            restore_terminal();
            eprintln!("ziptide-tui: failed to initialize terminal: {err}");
            return ExitCode::from(1);
        }
    };

    let run_result = run_event_loop(&mut terminal, &mut app);
    restore_terminal();
    let _ = terminal.show_cursor();

    if let Err(err) = run_result {
        eprintln!("ziptide-tui: {err}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    while !app.should_quit {
        app.tick();
        terminal.draw(|frame| ui::draw(frame, app))?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                // On Windows crossterm emits both Press and Release events
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key);
                }
            }
        }
    }
    Ok(())
}
