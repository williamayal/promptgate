//! Print confusion matrices for the bundled corpora:
//! `cargo run --example eval`

#[path = "../tests/common/mod.rs"]
mod common;

fn main() -> Result<(), promptgate::Error> {
    let gate = promptgate::Gate::builder().build()?;
    for (name, raw) in [
        ("corpus.jsonl (tuning)", common::CORPUS),
        ("blind.jsonl (never tuned on)", common::BLIND),
    ] {
        let corpus = common::parse(raw);
        let attacks = corpus.iter().filter(|s| s.label == "attack").count();
        println!(
            "== {name}: {} samples ({attacks} attack, {} benign)",
            corpus.len(),
            corpus.len() - attacks
        );
        let (m, misses) = common::evaluate(&gate, &corpus);
        common::print_report(&m, &misses);
        println!();
    }
    Ok(())
}
