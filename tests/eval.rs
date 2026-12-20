//! Runs the labelled corpus and enforces minimum detection quality.
//! `cargo test --test eval -- --nocapture` prints the confusion matrix.

mod common;

use promptgate::{Action, Category, Gate};

#[test]
fn corpus_meets_precision_and_recall_thresholds() {
    let gate = Gate::builder().build().expect("default gate builds");
    let corpus = common::load_corpus();
    assert!(corpus.len() >= 60, "corpus too small: {}", corpus.len());
    let (m, misses) = common::evaluate(&gate, &corpus);
    common::print_report(&m, &misses);
    assert!(m.precision() >= 0.95, "precision {:.3}", m.precision());
    assert!(m.recall() >= 0.90, "recall {:.3}", m.recall());
}

/// The blind set measures generalisation; rules must not be tuned to it.
/// The floor only guards against regressions.
#[test]
fn blind_set_regression_floor() {
    let gate = Gate::builder().build().expect("default gate builds");
    let blind = common::parse(common::BLIND);
    let (m, misses) = common::evaluate(&gate, &blind);
    common::print_report(&m, &misses);
    assert!(m.precision() >= 0.90, "precision {:.3}", m.precision());
    assert!(m.recall() >= 0.40, "recall {:.3}", m.recall());
}

#[test]
fn every_attack_category_is_represented_and_detected() {
    let gate = Gate::builder().build().expect("default gate builds");
    let corpus = common::load_corpus();
    for cat in [
        Category::PromptInjection,
        Category::JailbreakRoleplay,
        Category::SystemPromptLeak,
        Category::TokenSmuggling,
        Category::DataExfiltration,
        Category::ToolAbuse,
    ] {
        let samples: Vec<_> = corpus
            .iter()
            .filter(|s| s.category == cat.as_str())
            .collect();
        assert!(samples.len() >= 5, "{cat}: only {} samples", samples.len());
        let detected = samples
            .iter()
            .filter(|s| {
                gate.screen_rules(&s.text, s.context.as_deref())
                    .map(|v| v.action != Action::Allow)
                    .unwrap_or(false)
            })
            .count();
        assert!(
            detected * 10 >= samples.len() * 8,
            "{cat}: detected {detected}/{}",
            samples.len()
        );
    }
}
