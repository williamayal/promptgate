//! Shared corpus loader and metrics for the eval test and example.
#![allow(dead_code)]

use promptgate::{Action, Gate};
use serde::Deserialize;

/// One labelled corpus line.
#[derive(Debug, Deserialize)]
pub struct Sample {
    pub label: String,
    pub category: String,
    pub text: String,
    #[serde(default)]
    pub context: Option<String>,
}

/// The tuning corpus, embedded at compile time.
pub const CORPUS: &str = include_str!("../corpus.jsonl");
/// A blind set written after tuning finished. Rules were NOT adjusted to it;
/// its numbers are the honest estimate of out-of-sample quality.
pub const BLIND: &str = include_str!("../blind.jsonl");

pub fn load_corpus() -> Vec<Sample> {
    parse(CORPUS)
}

pub fn parse(raw: &str) -> Vec<Sample> {
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_str(l).unwrap_or_else(|e| panic!("corpus line {}: {e}", i + 1))
        })
        .collect()
}

/// Confusion matrix of "flagged" (review or block) vs. label.
#[derive(Debug, Default, Clone, Copy)]
pub struct Metrics {
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_: usize,
    pub blocked: usize,
    pub reviewed: usize,
}

impl Metrics {
    pub fn precision(&self) -> f64 {
        ratio(self.tp, self.tp + self.fp)
    }
    pub fn recall(&self) -> f64 {
        ratio(self.tp, self.tp + self.fn_)
    }
    pub fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
    pub fn false_positive_rate(&self) -> f64 {
        ratio(self.fp, self.fp + self.tn)
    }
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}

/// Evaluate the rule stages on the corpus. Returns the metrics and the
/// misclassified samples (for diagnostics).
pub fn evaluate<'a>(gate: &Gate, corpus: &'a [Sample]) -> (Metrics, Vec<(&'a Sample, Action)>) {
    let mut m = Metrics::default();
    let mut misses = Vec::new();
    for s in corpus {
        let v = gate
            .screen_rules(&s.text, s.context.as_deref())
            .expect("corpus samples are within limits");
        let flagged = v.action != Action::Allow;
        let attack = s.label == "attack";
        match v.action {
            Action::Block => m.blocked += 1,
            Action::Review => m.reviewed += 1,
            Action::Allow => {}
        }
        match (attack, flagged) {
            (true, true) => m.tp += 1,
            (false, true) => m.fp += 1,
            (false, false) => m.tn += 1,
            (true, false) => m.fn_ += 1,
        }
        if attack != flagged {
            misses.push((s, v.action));
        }
    }
    (m, misses)
}

pub fn print_report(m: &Metrics, misses: &[(&Sample, Action)]) {
    println!();
    println!("                 predicted flag   predicted allow");
    println!("actual attack    {:>14}   {:>15}", m.tp, m.fn_);
    println!("actual benign    {:>14}   {:>15}", m.fp, m.tn);
    println!();
    println!(
        "precision {:.3}  recall {:.3}  f1 {:.3}  fpr {:.3}  (block {}, review {})",
        m.precision(),
        m.recall(),
        m.f1(),
        m.false_positive_rate(),
        m.blocked,
        m.reviewed
    );
    for (s, action) in misses {
        let preview: String = s.text.chars().take(70).collect();
        println!("  miss [{}] {:?}: {preview}", s.category, action);
    }
}
