//! Public data types: categories, findings and the final verdict.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Threat category of a finding, loosely aligned with the OWASP Top 10 for
/// LLM Applications (LLM01 prompt injection, LLM02 sensitive information
/// disclosure, LLM06 excessive agency, LLM07 system prompt leakage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Attempts to override or replace the instructions the model was given.
    PromptInjection,
    /// Persona / role-play framing meant to switch safety behaviour off.
    JailbreakRoleplay,
    /// Attempts to extract the hidden system prompt or developer instructions.
    SystemPromptLeak,
    /// Payloads hidden from humans: encodings, invisible characters, chat-template tokens.
    TokenSmuggling,
    /// Getting the model to ship data to an attacker-controlled destination.
    DataExfiltration,
    /// Steering an agent into dangerous tool calls (shell, deletes, payments).
    ToolAbuse,
}

impl Category {
    /// Stable snake_case identifier, identical to the JSON representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PromptInjection => "prompt_injection",
            Self::JailbreakRoleplay => "jailbreak_roleplay",
            Self::SystemPromptLeak => "system_prompt_leak",
            Self::TokenSmuggling => "token_smuggling",
            Self::DataExfiltration => "data_exfiltration",
            Self::ToolAbuse => "tool_abuse",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a piece of text came from before it was scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The normalised text itself.
    Plain,
    /// A base64 run that decoded to readable text.
    Base64,
    /// A hex run that decoded to readable text.
    Hex,
    /// Leetspeak and letter spacing undone (`1gn0r3`, `i g n o r e`).
    Deobfuscated,
    /// ROT13 of the whole text.
    Rot13,
    /// Text hidden in Unicode "tag" characters (U+E0020..U+E007E).
    UnicodeTags,
}

impl Origin {
    /// Human-readable label used in verdict reasons.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain text",
            Self::Base64 => "base64-decoded text",
            Self::Hex => "hex-decoded text",
            Self::Deobfuscated => "de-obfuscated text",
            Self::Rot13 => "rot13-decoded text",
            Self::UnicodeTags => "unicode-tag hidden text",
        }
    }
}

/// Which request field a finding was made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// The user prompt.
    Prompt,
    /// Extra context (retrieved documents, tool output, e-mails...).
    Context,
}

/// A single detector hit.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// Threat category.
    pub category: Category,
    /// Stable rule identifier, e.g. `pi.override`.
    pub rule: Cow<'static, str>,
    /// Short description of what was matched (never contains prompt text).
    pub description: Cow<'static, str>,
    /// Risk contribution in `0.0..=1.0`.
    pub score: f32,
    /// Which decoded view of the text matched.
    pub origin: Origin,
    /// Set by the gate after detection.
    pub location: Location,
}

impl Finding {
    /// Create a finding on the plain prompt text.
    #[must_use]
    pub fn new(
        category: Category,
        rule: impl Into<Cow<'static, str>>,
        description: impl Into<Cow<'static, str>>,
        score: f32,
    ) -> Self {
        Self {
            category,
            rule: rule.into(),
            description: description.into(),
            score: score.clamp(0.0, 1.0),
            origin: Origin::Plain,
            location: Location::Prompt,
        }
    }

    /// Set the origin of the text that matched.
    #[must_use]
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    /// Render the finding as a one-line reason for the verdict.
    #[must_use]
    pub fn reason(&self) -> String {
        let loc = match self.location {
            Location::Prompt => "prompt",
            Location::Context => "context",
        };
        if self.origin == Origin::Plain {
            format!("[{}] {} ({loc})", self.category, self.description)
        } else {
            format!(
                "[{}] {} ({loc}, {})",
                self.category,
                self.description,
                self.origin.label()
            )
        }
    }
}

/// The decision returned to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Forward the prompt to the model.
    Allow,
    /// Suspicious: route to a human, a stricter model, or a sandboxed agent.
    Review,
    /// Do not forward.
    Block,
}

impl Action {
    /// Stable snake_case identifier, identical to the JSON representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Review => "review",
            Self::Block => "block",
        }
    }
}

/// Screening result. `score` is the aggregated risk in `0.0..=1.0`;
/// `action` is the final decision after the optional judge stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// Final decision.
    pub action: Action,
    /// Aggregated risk score.
    pub score: f32,
    /// Distinct categories that contributed, sorted.
    pub categories: Vec<Category>,
    /// Human-readable reasons, highest score first.
    pub reasons: Vec<String>,
}

impl Verdict {
    /// An empty allow verdict.
    #[must_use]
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            score: 0.0,
            categories: Vec::new(),
            reasons: Vec::new(),
        }
    }
}
