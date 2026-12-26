//! `similaire-gate --policy DIR --work DIR --out DIR --now RFC3339 [--bootstrap | --big-change]`
//!
//! Reads the work folder, builds the catalog with `similaire-core` and writes the files to publish. Exit code 0 is
//! success, 2 is input that can't be used, 3 is a run that stopped because something looks wrong. On 2 and 3 nothing is
//! written.
//!
//! What it prints is counts and names from `policy/sources.json`, never a name, key or address from a listing: logs of a
//! public repository are public.

mod files;
mod report;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use jiff::Timestamp;
use similaire_core::{Run, Stop, build};

use files::{Bad, Outputs, ndjson, read_inputs, waiting_text, write_outputs};

const USAGE: &str = "usage: similaire-gate --policy DIR --work DIR --out DIR --now RFC3339 [--bootstrap | --big-change]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    /// The first run: there is no last catalog.
    Bootstrap,
    /// A source was added or removed: skip the three size limits.
    BigChange,
}

struct Args {
    policy: PathBuf,
    work: PathBuf,
    out: PathBuf,
    now: Timestamp,
    mode: Mode,
}

fn usage(why: &str) -> Bad {
    Bad::Usage(format!("{why}\n{USAGE}"))
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, Bad> {
    let mut args = args.into_iter();
    let (mut policy, mut work, mut out, mut now) = (None, None, None, None);
    let (mut bootstrap, mut big_change) = (false, false);
    while let Some(flag) = args.next() {
        let slot = match flag.as_str() {
            "--policy" => &mut policy,
            "--work" => &mut work,
            "--out" => &mut out,
            "--now" => &mut now,
            "--bootstrap" | "--big-change" => {
                let seen = if flag == "--bootstrap" {
                    &mut bootstrap
                } else {
                    &mut big_change
                };
                if std::mem::replace(seen, true) {
                    return Err(usage("an argument is repeated"));
                }
                continue;
            }
            _ => return Err(usage("unknown argument")),
        };
        let value = args
            .next()
            .ok_or_else(|| usage("an argument has no value"))?;
        if slot.replace(value).is_some() {
            return Err(usage("an argument is repeated"));
        }
    }
    let mode = match (bootstrap, big_change) {
        (true, true) => return Err(usage("--bootstrap and --big-change exclude each other")),
        (true, false) => Mode::Bootstrap,
        (false, true) => Mode::BigChange,
        (false, false) => Mode::Normal,
    };
    let need = |value: Option<String>| value.ok_or_else(|| usage("an argument is missing"));
    let now: Timestamp = need(now)?
        .parse()
        .map_err(|_| usage("--now is not an RFC 3339 date"))?;
    Ok(Args {
        policy: PathBuf::from(need(policy)?),
        work: PathBuf::from(need(work)?),
        out: PathBuf::from(need(out)?),
        // Dates are written in whole seconds everywhere.
        now: Timestamp::from_second(now.as_second()).map_err(|_| usage("--now is out of range"))?,
        mode,
    })
}

enum Failure {
    Bad(Bad),
    Stop {
        stop: Stop,
        sources: Vec<String>,
        listings: BTreeMap<String, usize>,
    },
    /// A file could not be written. The reason is the machine's, not ours to print.
    Write,
}

fn run() -> Result<String, Failure> {
    let args = parse_args(std::env::args().skip(1)).map_err(Failure::Bad)?;
    let inputs = read_inputs(&args.policy, &args.work, args.mode == Mode::Bootstrap)
        .map_err(Failure::Bad)?;
    let listings = report::listings_per_source(&inputs.candidates);
    let sources: Vec<String> = inputs
        .policy
        .sources
        .iter()
        .map(|s| s.name.clone())
        .collect();
    let run = Run {
        candidates: inputs.candidates,
        previous: inputs.previous,
        delisted: inputs.delisted,
        waiting: inputs.waiting,
        answered: inputs.answered,
        gone_pages: inputs.gone_pages,
        big_change: args.mode != Mode::Normal,
    };
    let previous = run.previous.len();
    let outcome =
        build(run, &inputs.policy, inputs.threats, args.now).map_err(|stop| Failure::Stop {
            stop,
            sources,
            listings,
        })?;

    let to_bad = |_: serde_json::Error| Failure::Write;
    let files = Outputs {
        catalog: ndjson(&outcome.entries).map_err(to_bad)?,
        delisted: ndjson(&outcome.delisted).map_err(to_bad)?,
        report: report::report_text(
            &outcome,
            previous,
            args.now,
            inputs.waiting_state_missing,
            &inputs.skipped,
        )
        .map_err(to_bad)?,
        waiting: waiting_text(&outcome.waiting).map_err(to_bad)?,
    };
    write_outputs(&args.out, &args.work, &files).map_err(|_| Failure::Write)?;
    Ok(report::summary(&outcome, previous, inputs.skipped.len()))
}

fn main() -> ExitCode {
    match run() {
        Ok(summary) => {
            print!("{summary}");
            ExitCode::SUCCESS
        }
        Err(Failure::Bad(bad)) => {
            eprintln!("similaire-gate: {bad}");
            ExitCode::from(2)
        }
        Err(Failure::Stop {
            stop,
            sources,
            listings,
        }) => {
            print!("{}", report::stopped(&stop, &sources, &listings));
            ExitCode::from(3)
        }
        Err(Failure::Write) => {
            eprintln!("similaire-gate: the files could not be written");
            ExitCode::from(1)
        }
    }
}
