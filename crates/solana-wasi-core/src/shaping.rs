//! Tool-output shaping shared by every Solana plugin: the red/amber/green
//! verdict envelope, and token-budget-aware truncation so a plugin's output
//! never blows past the caller's context budget. No wasm dependency.

use std::fmt;

/// A closed traffic-light verdict. `Unknown` is a first-class outcome, not
/// an error path collapsed into `Red` or `Green` — a risk-assessment plugin
/// that can't get clean evidence must say so rather than guess, and callers
/// (both the LLM and a human reading logs) need to tell "we checked, it's
/// bad" apart from "we couldn't check."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Green,
    Amber,
    Red,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Green => "green",
            Verdict::Amber => "amber",
            Verdict::Red => "red",
            Verdict::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Roughly estimate token count for a token-budgeted tool output. This is a
/// coarse heuristic (~4 characters per token, the common rule of thumb for
/// English text under BPE-style tokenizers), not a real tokenizer — good
/// enough to keep output comfortably under a caller's budget without
/// pulling in a full tokenizer dependency for a wasm component.
pub fn approx_token_count(s: &str) -> usize {
    s.chars().count().div_ceil(4)
}

/// Greedily keep as many `lines` (in order) as fit within `max_tokens`
/// (estimated via [`approx_token_count`], including a joining newline per
/// line). If any line had to be dropped, append a final marker line so the
/// truncation is visible to the reader rather than silent.
pub fn fit_to_budget(lines: &[String], max_tokens: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut dropped = 0usize;
    for line in lines {
        let cost = approx_token_count(line) + 1; // +1 for the joining newline
        if used + cost > max_tokens {
            dropped += lines.len() - out.len();
            break;
        }
        used += cost;
        out.push(line.clone());
    }
    if dropped > 0 {
        out.push(format!(
            "... {dropped} more line(s) omitted to fit the output budget."
        ));
    }
    out
}

/// Render a verdict + reasons as the plain-text tool output both Solana
/// plugins return: a `VERDICT: <word>` line followed by one bulleted reason
/// per line, truncated to `max_tokens` total.
pub fn render_verdict_report(verdict: Verdict, reasons: &[String], max_tokens: usize) -> String {
    let header = format!("VERDICT: {verdict}");
    let header_cost = approx_token_count(&header) + 1;
    let budget_for_reasons = max_tokens.saturating_sub(header_cost);

    let bullet_lines: Vec<String> = reasons.iter().map(|r| format!("- {r}")).collect();
    let kept = fit_to_budget(&bullet_lines, budget_for_reasons);

    let mut out = vec![header];
    out.extend(kept);
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_display_matches_as_str() {
        assert_eq!(Verdict::Red.to_string(), "red");
        assert_eq!(Verdict::Unknown.as_str(), "unknown");
    }

    #[test]
    fn token_count_is_roughly_chars_over_four() {
        assert_eq!(approx_token_count(""), 0);
        assert_eq!(approx_token_count("abcd"), 1);
        assert_eq!(approx_token_count("abcde"), 2);
    }

    #[test]
    fn fit_to_budget_keeps_everything_when_it_fits() {
        let lines = vec!["short".to_string(), "also short".to_string()];
        let kept = fit_to_budget(&lines, 1000);
        assert_eq!(kept, lines);
    }

    #[test]
    fn fit_to_budget_drops_and_marks_when_over_budget() {
        let lines: Vec<String> = (0..50)
            .map(|i| format!("reason number {i} is fairly long here"))
            .collect();
        let kept = fit_to_budget(&lines, 20);
        assert!(kept.len() < lines.len());
        assert!(kept.last().unwrap().contains("more line(s) omitted"));
    }

    #[test]
    fn render_verdict_report_includes_header_and_reasons() {
        let reasons = vec![
            "mint authority is active".to_string(),
            "freeze authority is active".to_string(),
        ];
        let out = render_verdict_report(Verdict::Red, &reasons, 200);
        assert!(out.starts_with("VERDICT: red"));
        assert!(out.contains("- mint authority is active"));
        assert!(out.contains("- freeze authority is active"));
    }

    #[test]
    fn render_verdict_report_respects_tight_budget() {
        let reasons: Vec<String> = (0..100)
            .map(|i| format!("reason {i} with some extra padding text"))
            .collect();
        let out = render_verdict_report(Verdict::Amber, &reasons, 40);
        assert!(approx_token_count(&out) <= 60); // some slack for the omission marker itself
        assert!(out.starts_with("VERDICT: amber"));
    }
}
