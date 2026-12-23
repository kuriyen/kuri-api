//! Holds the crate to the answers of the Lean model.
//!
//! ```text
//! compare MODEL [COUNT [SEED]]
//! ```
//!
//! Runs the cases in `cases.jsonl` and COUNT made up from SEED through both,
//! and fails at the first step that they answer differently, printing the
//! case. Such a case belongs in `cases.jsonl` once it is understood.
//! `compare --write` writes that file from `fixed.rs`.

mod cases;
mod fixed;
mod random;
mod rust;

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/cases.jsonl");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let committed: String = fixed::all().iter().map(|c| format!("{c}\n")).collect();
    if args.first().is_some_and(|a| a == "--write") {
        std::fs::write(FILE, committed).expect("cases.jsonl can be written");
        return;
    }
    let model = args.first().expect("the path of the model's program");
    let number = |i: usize, default: u64| {
        args.get(i)
            .map_or(default, |a| a.parse().expect("a number"))
    };
    let (count, seed) = (number(1, 20_000), number(2, 1));

    let file = std::fs::read_to_string(FILE).expect("cases.jsonl can be read");
    assert!(
        file == committed,
        "cases.jsonl is not what fixed.rs makes: run with --write"
    );
    let mut cases: Vec<Value> = file
        .lines()
        .map(|line| serde_json::from_str(line).expect("a case is JSON"))
        .collect();
    let committed = cases.len();
    cases.extend(random::cases(seed, count));

    let answers = ask(model, &cases);
    assert_eq!(answers.len(), cases.len(), "the model stopped early");
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for (i, (case, answer)) in cases.iter().zip(&answers).enumerate() {
        let model: Vec<&str> = answer
            .as_array()
            .expect("a list of answers")
            .iter()
            .map(|a| a.as_str().expect("an answer is text"))
            .collect();
        let rust = rust::run(case);
        for (step, (r, m)) in rust.iter().zip(&model).enumerate() {
            if r != m {
                eprintln!(
                    "case {i}, seed {seed}, step {step}\n  Rust:  {r}\n  model: {m}\n  step:  {}\n  case:  {case}",
                    case["steps"][step]
                );
                std::process::exit(1);
            }
            let kind = case["steps"][step]["do"].as_str().unwrap_or_default();
            *seen.entry(format!("{kind}: {}", outcome(r))).or_default() += 1;
        }
        assert_eq!(rust.len(), model.len(), "case {i}: steps are missing");
    }
    // So that a look at the log tells whether the cases reach everything.
    for (what, times) in &seen {
        println!("{times:8}  {what}");
    }
    println!("{committed} fixed cases and {count} made up from seed {seed}: the same answers");
    let missing: Vec<&str> = random::REACHES
        .iter()
        .copied()
        .filter(|want| !seen.contains_key(*want))
        .collect();
    if count >= 10_000 && !missing.is_empty() {
        eprintln!("no case reached: {missing:?}");
        std::process::exit(1);
    }
}

/// An answer without what differs from case to case.
fn outcome(answer: &str) -> &str {
    let answer = answer.rsplit_once(" [").map_or(answer, |(a, _)| a);
    if answer.starts_with("ok ") {
        "ok"
    } else if answer.len() > 60 {
        "bytes"
    } else {
        answer
    }
}

fn ask(model: &str, cases: &[Value]) -> Vec<Value> {
    let mut child = Command::new(model)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the model's program starts");
    let mut stdin = child.stdin.take().expect("its input");
    let lines: String = cases.iter().map(|c| format!("{c}\n")).collect();
    // From a thread of its own, since the model answers as it reads.
    let writer = std::thread::spawn(move || stdin.write_all(lines.as_bytes()));
    let out = child.wait_with_output().expect("the model runs");
    writer
        .join()
        .expect("the writer runs")
        .expect("the model reads every case");
    assert!(out.status.success(), "the model failed: {}", out.status);
    String::from_utf8(out.stdout)
        .expect("text")
        .lines()
        .map(|line| serde_json::from_str(line).expect("an answer is JSON"))
        .collect()
}
