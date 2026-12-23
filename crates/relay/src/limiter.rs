//! Per-IP abuse gating: a sliding-window connection budget plus an
//! auth-failure ban list.
//!
//! The audit measured ~1.3k unthrottled auth attempts/sec against the relay —
//! token guessing is only bounded by entropy. This module bounds it per
//! client IP:
//! - every WS upgrade / HTTP info call counts against a connection budget
//!   (sliding window); over-budget attempts are denied with `Retry-After`;
//! - every failed authentication is recorded; too many within the failure
//!   window bans the IP for a fixed cooldown.
//!
//! Fail-open by design: if the tracking table hits its hard cap (an address
//! spray), new IPs are simply not throttled rather than the relay OOMing
//! through its own limiter. All state is in-memory (nothing persists across
//! restarts), which is fine — windows are seconds, not hours.

use dashmap::DashMap;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Budgets. Defaults are generous for legitimate use — a fleet of dozens of
/// agents behind one NAT mass-reconnecting after a relay restart stays under
/// the budget, while scripted token guessing (thousands/sec) is cut off.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Max new connections (WS upgrades + HTTP info calls) per IP within
    /// `conn_window`. Denials also count (the window only drains when the IP
    /// goes quiet). `0` disables the connection budget.
    pub max_conns: usize,
    pub conn_window: Duration,
    /// Auth failures within `failure_window` before the IP is banned.
    /// `0` disables failure tracking.
    pub max_failures: usize,
    pub failure_window: Duration,
    /// How long a ban lasts. Fixed (not extended): a banned IP cannot connect,
    /// so it cannot generate further failures; by the time the ban lifts, the
    /// failure window has long drained.
    pub ban_duration: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_conns: 60,
            conn_window: Duration::from_secs(10),
            max_failures: 10,
            failure_window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(300),
        }
    }
}

/// Verdict for one connection attempt.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Allow,
    Deny {
        /// How long the caller should wait before retrying.
        retry_after: Duration,
        /// Sequence number of this denial for the source (1st, 2nd, …). Lets
        /// callers log the FIRST denial and then only every Nth, so a flood
        /// produces a visible signal without flooding the journal itself.
        nth: u64,
    },
}

#[derive(Default)]
struct IpWindows {
    /// ALLOWED connection attempts inside the current window. Never longer
    /// than the per-IP budget (denied attempts are not recorded here).
    conns: VecDeque<Instant>,
    failures: VecDeque<Instant>,
    banned_until: Option<Instant>,
    /// While set, the source is in a denial spree: every attempt is denied and
    /// refreshes it, and it only ends after a full window with NO attempt.
    /// This is what appending every denied attempt to `conns` used to achieve
    /// — at the price of a deque that grew with the attempt rate.
    denied_until: Option<Instant>,
    denials: u64,
}

/// Hard ceiling on tracked IPs. Beyond it, previously unseen IPs are not
/// throttled (fail-open); stale entries are swept periodically so the table
/// stays bounded without a background task.
const MAX_TRACKED_IPS: usize = 100_000;
/// Sweep the table every N limiter operations (amortized cleanup).
const SWEEP_EVERY: u64 = 4096;

pub struct RateLimiter {
    limits: Limits,
    entries: DashMap<IpAddr, IpWindows>,
    ops: AtomicU64,
}

impl RateLimiter {
    pub fn new(limits: Limits) -> Self {
        RateLimiter {
            limits,
            entries: DashMap::new(),
            ops: AtomicU64::new(0),
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Check — and count — one connection attempt from `ip`. Denials are also
    /// counted, so a client that keeps hammering stays denied until it pauses
    /// for a full window.
    pub fn gate_connection(&self, ip: IpAddr) -> Verdict {
        let l = &self.limits;
        if l.max_conns == 0 && l.max_failures == 0 {
            return Verdict::Allow; // limiter fully disabled
        }
        let now = Instant::now();
        if self.ops.fetch_add(1, Ordering::Relaxed).is_multiple_of(SWEEP_EVERY) {
            self.sweep(now);
        }
        // Fail-open beyond the tracking cap.
        if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_TRACKED_IPS {
            self.sweep(now);
            if self.entries.len() >= MAX_TRACKED_IPS {
                return Verdict::Allow;
            }
        }
        let mut w = self.entries.entry(ip).or_default();

        // Active ban first.
        if let Some(until) = w.banned_until {
            if now < until {
                w.denials += 1;
                return Verdict::Deny {
                    retry_after: until - now,
                    nth: w.denials,
                };
            }
            w.banned_until = None;
        }
        if l.max_conns == 0 {
            return Verdict::Allow; // budget off, failure-ban-only mode
        }

        while w.conns.front().is_some_and(|t| now.saturating_duration_since(*t) > l.conn_window) {
            w.conns.pop_front();
        }
        // A denial spree ends only after a full window with NO attempt (each
        // denied attempt refreshes it below). Same policy as before — "a client
        // that keeps hammering stays denied until it pauses for a full window"
        // — without recording the denied attempts themselves, which let a
        // hammering client grow `conns` without bound (attempt rate × window)
        // and made the prune loop above walk all of it under this entry's
        // write guard.
        if w.denied_until.is_some_and(|t| now >= t) {
            w.denied_until = None;
        }
        if w.conns.len() >= l.max_conns || w.denied_until.is_some() {
            // When could an attempt be allowed again? Once the window holds
            // fewer than `max_conns` allowed attempts AND the spree is over.
            let until_budget = if w.conns.len() >= l.max_conns {
                w.conns
                    .get(w.conns.len() - l.max_conns)
                    .map(|t| l.conn_window.saturating_sub(now.saturating_duration_since(*t)))
                    .unwrap_or(Duration::ZERO)
            } else {
                Duration::ZERO
            };
            let until_spree = w
                .denied_until
                .map(|t| t.saturating_duration_since(now))
                .unwrap_or(Duration::ZERO);
            w.denials += 1;
            w.denied_until = Some(now + l.conn_window);
            return Verdict::Deny {
                retry_after: until_budget.max(until_spree).max(Duration::from_millis(1)),
                nth: w.denials,
            };
        }
        w.conns.push_back(now);
        w.denials = 0; // recovered: a later denial is a fresh sequence
        Verdict::Allow
    }

    /// Record a failed authentication from `ip`. Too many within the failure
    /// window bans the IP for `ban_duration`.
    pub fn record_failure(&self, ip: IpAddr) {
        let l = &self.limits;
        if l.max_failures == 0 {
            return;
        }
        let now = Instant::now();
        if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_TRACKED_IPS {
            self.sweep(now);
            if self.entries.len() >= MAX_TRACKED_IPS {
                return; // fail-open
            }
        }
        let mut w = self.entries.entry(ip).or_default();
        while w.failures.front().is_some_and(|t| now.saturating_duration_since(*t) > l.failure_window)
        {
            w.failures.pop_front();
        }
        w.failures.push_back(now);
        let banned = if w.failures.len() > l.max_failures {
            w.banned_until = Some(now + l.ban_duration);
            w.failures.clear();
            true
        } else {
            false
        };
        // Release the entry's write guard BEFORE logging: the subscriber writes
        // synchronously to stdout, and on a full pipe that write blocks — held
        // under a limiter shard's write guard it would stall every other
        // limiter operation (`sweep` takes ALL shards) precisely under the
        // flood that produces the line.
        drop(w);
        if banned {
            // Loud on purpose: a tripped ban is an attack signal the operator
            // must see. No IP in the message — logs never carry client
            // addresses (see `actor_tag`); correlation uses the limiter's own
            // accounting, not the log line.
            tracing::warn!(
                "auth-failure threshold exceeded: banning this source for {:?} \
                 ({} failures within {:?})",
                l.ban_duration,
                l.max_failures + 1,
                l.failure_window
            );
        }
    }

    /// Clear the failure streak after a successful authentication, so a
    /// long-lived legit client behind NAT never accumulates toward a ban from
    /// occasional blips.
    pub fn record_success(&self, ip: IpAddr) {
        if let Some(mut w) = self.entries.get_mut(&ip) {
            w.failures.clear();
        }
    }

    /// Drop entries with no live window and no active ban.
    fn sweep(&self, now: Instant) {
        let horizon = self
            .limits
            .conn_window
            .max(self.limits.failure_window);
        self.entries.retain(|_, w| {
            w.banned_until.is_some_and(|u| u > now)
                || w.conns.back().is_some_and(|t| now.saturating_duration_since(*t) < horizon)
                || w
                    .failures
                    .back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < horizon)
        });
    }
}

/// Constant-time equality for secrets (auth/server tokens): no early exit on
/// the first differing byte, so a network observer cannot time-sweep the token
/// prefix-by-prefix. Comparing lengths still leaks the length, which is
/// standard and acceptable (padding would complicate every caller for little
/// gain).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Pseudonymize a client IP for logs: an 8-hex tag of `salt || ip`. The salt is
/// random per relay process, so tags are stable within an uptime (an operator
/// can correlate events from one actor, or tell two actors apart) but cannot
/// be reversed to an address — the relay's logs must never contain client IPs
/// or message contents, only these opaque actor tags.
pub fn actor_tag(salt: u128, ip: IpAddr) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    salt.hash(&mut h);
    ip.hash(&mut h);
    format!("{:016x}", h.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, n))
    }

    #[test]
    fn ct_eq_has_no_early_exit_and_matches_semantics() {
        assert!(ct_eq("secret", "secret"));
        assert!(!ct_eq("secret", "secreX"));
        assert!(!ct_eq("secret", "secrets")); // length differs
        assert!(ct_eq("", ""));
    }

    #[test]
    fn actor_tag_is_stable_within_salt_and_opaque_across_salts() {
        use std::net::Ipv4Addr;
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        // Same salt + ip → same tag (correlatable within one uptime).
        assert_eq!(actor_tag(42, a), actor_tag(42, a));
        // Different ips → different tags (actors distinguishable).
        assert_ne!(actor_tag(42, a), actor_tag(42, b));
        // Different salt → different tag (not reversible / not trackable
        // across restarts).
        assert_ne!(actor_tag(42, a), actor_tag(43, a));
        // And no tag ever contains the address itself.
        assert!(!actor_tag(42, a).contains("203"));
    }

    #[test]
    fn connection_budget_denies_over_limit_then_recovers() {
        let l = RateLimiter::new(Limits {
            max_conns: 3,
            conn_window: Duration::from_millis(80),
            max_failures: 0,
            ..Default::default()
        });
        for _ in 0..3 {
            assert_eq!(l.gate_connection(ip(1)), Verdict::Allow);
        }
        match l.gate_connection(ip(1)) {
            Verdict::Deny { retry_after, .. } => assert!(retry_after <= Duration::from_millis(80)),
            v => panic!("4th attempt must be denied, got {v:?}"),
        }
        // A different IP has its own budget.
        assert_eq!(l.gate_connection(ip(2)), Verdict::Allow);
        // After the window drains, the original IP is allowed again.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(l.gate_connection(ip(1)), Verdict::Allow);
    }

    #[test]
    fn denials_count_so_hammering_stays_denied() {
        let l = RateLimiter::new(Limits {
            max_conns: 2,
            conn_window: Duration::from_millis(200),
            max_failures: 0,
            ..Default::default()
        });
        assert_eq!(l.gate_connection(ip(3)), Verdict::Allow);
        assert_eq!(l.gate_connection(ip(3)), Verdict::Allow);
        // Denied attempts keep the window full: still denied at t=~60ms.
        std::thread::sleep(Duration::from_millis(60));
        assert!(matches!(l.gate_connection(ip(3)), Verdict::Deny { .. }));
    }

    #[test]
    fn auth_failures_ban_and_ban_expires() {
        let l = RateLimiter::new(Limits {
            max_conns: 0, // ban-only mode still works without a budget
            max_failures: 2,
            failure_window: Duration::from_secs(60),
            ban_duration: Duration::from_millis(120),
            ..Default::default()
        });
        l.record_failure(ip(4));
        l.record_failure(ip(4));
        assert_eq!(l.gate_connection(ip(4)), Verdict::Allow); // 2 == max, not over
        l.record_failure(ip(4)); // 3rd within window → banned
        match l.gate_connection(ip(4)) {
            Verdict::Deny { retry_after, .. } => assert!(retry_after <= Duration::from_millis(120)),
            v => panic!("banned IP must be denied, got {v:?}"),
        }
        // Success clears a streak before it becomes a ban.
        l.record_failure(ip(5));
        l.record_success(ip(5));
        l.record_failure(ip(5));
        assert_eq!(l.gate_connection(ip(5)), Verdict::Allow);
        // Ban lifts after the cooldown.
        std::thread::sleep(Duration::from_millis(140));
        assert_eq!(l.gate_connection(ip(4)), Verdict::Allow);
    }

    #[test]
    fn failure_window_slides() {
        let l = RateLimiter::new(Limits {
            max_failures: 2,
            failure_window: Duration::from_millis(60),
            ban_duration: Duration::from_millis(200),
            ..Default::default()
        });
        l.record_failure(ip(6));
        std::thread::sleep(Duration::from_millis(70));
        l.record_failure(ip(6)); // first one expired → streak is 1, not 2
        l.record_failure(ip(6)); // now 2 == max, still no ban
        assert_eq!(l.gate_connection(ip(6)), Verdict::Allow);
    }

    #[test]
    fn denial_sequence_numbers_dedup_log_spam() {
        let l = RateLimiter::new(Limits {
            max_conns: 1,
            conn_window: Duration::from_millis(500),
            max_failures: 0,
            ..Default::default()
        });
        assert_eq!(l.gate_connection(ip(8)), Verdict::Allow);
        // Denials carry increasing nth (1, 2, 3…) so callers log only the
        // first and every Nth; after recovery the sequence restarts at 1.
        for expect in [1u64, 2, 3] {
            match l.gate_connection(ip(8)) {
                Verdict::Deny { nth, .. } => assert_eq!(nth, expect),
                v => panic!("expected denial #{expect}, got {v:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(550));
        assert_eq!(l.gate_connection(ip(8)), Verdict::Allow); // window drained
        match l.gate_connection(ip(8)) {
            Verdict::Deny { nth, .. } => assert_eq!(nth, 1, "sequence restarts after recovery"),
            v => panic!("expected denial after re-exceed, got {v:?}"),
        }
    }

    #[test]
    fn disabled_limiter_allows_everything() {
        let l = RateLimiter::new(Limits {
            max_conns: 0,
            max_failures: 0,
            ..Default::default()
        });
        for _ in 0..100 {
            assert_eq!(l.gate_connection(ip(7)), Verdict::Allow);
        }
        l.record_failure(ip(7)); // no-op when disabled
        assert_eq!(l.gate_connection(ip(7)), Verdict::Allow);
    }

    /// …and that policy must not cost memory: every denied attempt used to be
    /// appended to the per-IP deque, so a hammering client grew it with the
    /// attempt rate (× the window) and the prune loop walked all of it.
    #[test]
    fn hammering_keeps_the_window_bounded() {
        let l = RateLimiter::new(Limits {
            max_conns: 3,
            conn_window: Duration::from_secs(60),
            max_failures: 0,
            ..Default::default()
        });
        for _ in 0..3 {
            assert_eq!(l.gate_connection(ip(3)), Verdict::Allow);
        }
        for _ in 0..100_000 {
            assert!(matches!(l.gate_connection(ip(3)), Verdict::Deny { .. }));
        }
        {
            let w = l.entries.get(&ip(3)).expect("still tracked");
            assert!(
                w.conns.len() <= 3,
                "the deque never exceeds the budget, got {}",
                w.conns.len()
            );
            assert!(w.denied_until.is_some(), "still in a denial spree");
        }
    }
}
