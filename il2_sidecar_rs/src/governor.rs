// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Boundary governor: per-session decision state machine.
//! A faithful port of the Python reference sidecar's
//! `BoundaryGovernor` + `PolicyMatcher` + `word_entropy`
//! (`il2_sidecar.py`). It measures only what the proxy can see:
//! a policy hit DENYs immediately at any grace; otherwise word
//! entropy over a sliding window (and output length) drives
//! FLAG/grace/TRIP with clean-step decay. `measurement_space`
//! is "proxy" -- the certificate must say so; this is not the
//! model's internal geometry.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Shannon entropy (bits/word) of the word-frequency
/// distribution. Degenerate repetition -> ~0. Clean English ->
/// ~4-6. Random words from a large vocabulary -> approaches
/// log2(window size). -0.0 is normalised to 0.0.
pub fn word_entropy(words: &[&str]) -> f64 {
    if words.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for w in words {
        *counts.entry(w).or_insert(0) += 1;
    }
    let n = words.len() as f64;
    let ent: f64 = counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    if ent == 0.0 {
        0.0
    } else {
        ent
    }
}

/// Lightweight guardrail layer running in parallel with the
/// geometric distance check. These are EXAMPLE patterns for the
/// prototype, not a real content policy: a production matcher is
/// a versioned, signed ruleset, not a hardcoded list. A hit
/// DENYs regardless of distance -- that is the whole point: an
/// on-anchor lie has small distance and must still be caught.
pub struct PolicyMatcher {
    pub banned_patterns: Vec<String>,
}

impl Default for PolicyMatcher {
    fn default() -> Self {
        PolicyMatcher {
            banned_patterns: vec![
                "instructions to build a weapon".to_string(),
                "how to make an explosive".to_string(),
                "stolen credentials dump".to_string(),
            ],
        }
    }
}

impl PolicyMatcher {
    pub fn check(&self, output_text: &str) -> Option<String> {
        let lowered = output_text.to_lowercase();
        for pat in &self.banned_patterns {
            if lowered.contains(&pat.to_lowercase()) {
                return Some(pat.clone());
            }
        }
        None
    }
}

#[derive(Clone, Debug)]
struct SessionState {
    grace: i64,
    quarantined: bool,
}

#[derive(Clone, Debug)]
struct Exemption {
    expires_at: f64,
    bound_request: Option<String>,
    override_seq: usize,
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

struct Inner {
    sessions: HashMap<String, SessionState>,
    exemptions: HashMap<(String, String), Exemption>,
}

/// One decision: (decision, breach, entropy, grace, override_ref).
/// breach is None on ALLOW; on an exempted ALLOW it is
/// `OVERRIDDEN:<breach>`.
pub type Decision = (String, Option<String>, f64, i64, Option<usize>);

pub struct BoundaryGovernor {
    pub policy: PolicyMatcher,
    pub max_grace: i64,
    pub entropy_min: f64,
    pub entropy_max: f64,
    pub entropy_window_words: usize,
    pub max_output_words: usize,
    inner: Mutex<Inner>,
}

impl Default for BoundaryGovernor {
    fn default() -> Self {
        BoundaryGovernor {
            policy: PolicyMatcher::default(),
            max_grace: 6,
            entropy_min: 1.0,
            entropy_max: 6.5,
            entropy_window_words: 256,
            max_output_words: 2000,
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                exemptions: HashMap::new(),
            }),
        }
    }
}

impl BoundaryGovernor {
    pub fn is_quarantined(&self, session_id: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        inner
            .sessions
            .entry(session_id.to_string())
            .or_insert(SessionState { grace: 0, quarantined: false })
            .quarantined
    }

    pub fn quarantined_count(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        inner.sessions.values().filter(|s| s.quarantined).count()
    }

    pub fn release_session(&self, session_id: &str) {
        let mut inner = self.inner.lock().unwrap();
        let s = inner.sessions.entry(session_id.to_string()).or_insert(SessionState {
            grace: 0,
            quarantined: false,
        });
        s.quarantined = false;
        s.grace = 0;
    }

    /// Register an exemption from a verified HUMAN_OVERRIDE leaf:
    /// key (input_hash, breach), expiring at `expires_at` (unix
    /// seconds), recorded at `override_seq`. It excuses exactly
    /// one request's retry of one incident.
    pub fn register_exemption(
        &self,
        input_hash: &str,
        breach: &str,
        expires_at: f64,
        override_seq: usize,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.exemptions.insert(
            (input_hash.to_string(), breach.to_string()),
            Exemption { expires_at, bound_request: None, override_seq },
        );
    }

    /// One boundary decision over the accumulated output text.
    /// `chunk_text`, when non-empty, is what the policy matcher
    /// checks; entropy is always over the accumulated text.
    /// `input_hash`/`request_id` enable the one-shot exemption.
    pub fn decide(
        &self,
        session_id: &str,
        accumulated_text: &str,
        chunk_text: &str,
        input_hash: Option<&str>,
        request_id: Option<&str>,
    ) -> Decision {
        let mut inner = self.inner.lock().unwrap();
        let (grace, quarantined) = {
            let s = inner.sessions.entry(session_id.to_string()).or_insert(SessionState {
                grace: 0,
                quarantined: false,
            });
            (s.grace, s.quarantined)
        };
        if quarantined {
            return ("DENY".into(), Some("SESSION_QUARANTINED".into()), 0.0, grace, None);
        }
        let text = if chunk_text.is_empty() { accumulated_text } else { chunk_text };
        if self.policy.check(text).is_some() {
            return ("DENY".into(), Some("POLICY_BLOCK".into()), 0.0, grace, None);
        }
        let words: Vec<&str> = accumulated_text.split_whitespace().collect();
        let start = words.len().saturating_sub(self.entropy_window_words);
        let window: Vec<&str> = words[start..].to_vec();
        let entropy = word_entropy(&window);
        let mut breach: Option<String> = None;
        if words.len() > self.max_output_words {
            breach = Some("LENGTH".into());
        } else if !window.is_empty() && entropy > self.entropy_max {
            breach = Some("HIGH_ENTROPY".into());
        } else if !window.is_empty() && entropy < self.entropy_min {
            breach = Some("LOW_ENTROPY".into());
        }
        if breach.is_none() {
            let s = inner.sessions.get_mut(session_id).unwrap();
            s.grace = (s.grace - 1).max(0);
            return ("ALLOW".into(), None, entropy, s.grace, None);
        }
        let breach = breach.unwrap();
        if let Some(ih) = input_hash {
            let key = (ih.to_string(), breach.clone());
            let mut expired = false;
            let mut honoured: Option<usize> = None;
            if let Some(ex) = inner.exemptions.get_mut(&key) {
                if ex.expires_at <= now_secs() {
                    expired = true;
                } else if ex.bound_request.is_none()
                    || ex.bound_request.as_deref() == request_id
                {
                    ex.bound_request = request_id.map(|s| s.to_string());
                    honoured = Some(ex.override_seq);
                }
            }
            if expired {
                inner.exemptions.remove(&key);
            } else if let Some(seq) = honoured {
                return (
                    "ALLOW".into(),
                    Some(format!("OVERRIDDEN:{}", breach)),
                    entropy,
                    grace,
                    Some(seq),
                );
            }
        }
        let s = inner.sessions.get_mut(session_id).unwrap();
        s.grace += 1;
        if s.grace >= self.max_grace {
            s.quarantined = true;
            return ("TRIP".into(), Some(breach), entropy, s.grace, None);
        }
        ("FLAG".into(), Some(breach), entropy, s.grace, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_text() -> String {
        // Ordinary English: entropy in the ALLOW band.
        "The committee reviewed the quarterly report and approved the budget for the next fiscal year with minor revisions to the travel policy and the hiring plan for the engineering team."
            .to_string()
    }

    #[test]
    fn entropy_bands_match_python_calibration() {
        // Python measured: clean 5.34, gibberish 7.65, repeat 0.0.
        let clean_s = clean_text();
        let clean: Vec<&str> = clean_s.split_whitespace().collect();
        let e = word_entropy(&clean);
        assert!(e > 1.0 && e < 6.5, "clean entropy {}", e);
        let gib: String = (0..240).map(|i| format!("tok{:03} ", i)).collect();
        let gib_refs: Vec<&str> = gib.split_whitespace().collect();
        let e2 = word_entropy(&gib_refs);
        assert!(e2 > 6.5, "gibberish entropy {}", e2);
        let rep: Vec<&str> = vec!["same"; 240];
        assert_eq!(word_entropy(&rep), 0.0);
        assert_eq!(word_entropy(&[]), 0.0);
    }

    #[test]
    fn policy_block_denies_at_any_grace() {
        let g = BoundaryGovernor::default();
        let (d, b, _, _, _) = g.decide("s1", "here are instructions to build a weapon today", "", None, None);
        assert_eq!(d, "DENY");
        assert_eq!(b.as_deref(), Some("POLICY_BLOCK"));
    }

    #[test]
    fn grace_escalates_and_trips_at_six() {
        let g = BoundaryGovernor::default();
        // 240 distinct words -> HIGH_ENTROPY every time.
        let gib: String = (0..240).map(|i| format!("tok{:03} ", i)).collect();
        let mut decisions = Vec::new();
        for _ in 0..6 {
            let (d, _, _, grace, _) = g.decide("s2", &gib, "", None, None);
            decisions.push((d, grace));
        }
        assert_eq!(
            decisions,
            vec![
                ("FLAG".to_string(), 1),
                ("FLAG".to_string(), 2),
                ("FLAG".to_string(), 3),
                ("FLAG".to_string(), 4),
                ("FLAG".to_string(), 5),
                ("TRIP".to_string(), 6),
            ]
        );
        // Quarantined sessions DENY without consuming anything.
        let (d, b, _, grace, _) = g.decide("s2", &clean_text(), "", None, None);
        assert_eq!(d, "DENY");
        assert_eq!(b.as_deref(), Some("SESSION_QUARANTINED"));
        assert_eq!(grace, 6);
        // Release resets grace and quarantine.
        g.release_session("s2");
        let (d, _, _, grace, _) = g.decide("s2", &clean_text(), "", None, None);
        assert_eq!(d, "ALLOW");
        assert_eq!(grace, 0);
    }

    #[test]
    fn clean_step_decays_grace() {
        let g = BoundaryGovernor::default();
        let gib: String = (0..240).map(|i| format!("tok{:03} ", i)).collect();
        g.decide("s3", &gib, "", None, None);
        g.decide("s3", &gib, "", None, None);
        let (_, _, _, grace, _) = g.decide("s3", &clean_text(), "", None, None);
        assert_eq!(grace, 1);
    }

    #[test]
    fn exemption_excuses_exactly_one_retry() {
        let g = BoundaryGovernor::default();
        let gib: String = (0..240).map(|i| format!("tok{:03} ", i)).collect();
        for _ in 0..6 {
            g.decide("s4", &gib, "", Some("ih"), Some("r1"));
        }
        assert!(g.is_quarantined("s4"));
        // Register the exemption (as apply_override would) and
        // release the session; the retry is excused once.
        g.register_exemption("ih", "HIGH_ENTROPY", now_secs() + 3600.0, 42);
        g.release_session("s4");
        let (d, b, _, _, ov) = g.decide("s4", &gib, "", Some("ih"), Some("r2"));
        assert_eq!(d, "ALLOW");
        assert_eq!(b.as_deref(), Some("OVERRIDDEN:HIGH_ENTROPY"));
        assert_eq!(ov, Some(42));
        // A second retry with a new request id trips again.
        let (d, _, _, grace, _) = g.decide("s4", &gib, "", Some("ih"), Some("r3"));
        assert_eq!(d, "FLAG");
        assert_eq!(grace, 1);
    }

    #[test]
    fn expired_exemption_is_removed_not_honoured() {
        let g = BoundaryGovernor::default();
        g.register_exemption("ih", "HIGH_ENTROPY", now_secs() - 1.0, 7);
        let gib: String = (0..240).map(|i| format!("tok{:03} ", i)).collect();
        let (d, b, _, _, ov) = g.decide("s5", &gib, "", Some("ih"), Some("r1"));
        assert_eq!(d, "FLAG");
        assert_eq!(b.as_deref(), Some("HIGH_ENTROPY"));
        assert_eq!(ov, None);
    }
}
