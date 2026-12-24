/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Lock-free fixed-window atomic rate limiter backed by Moka.

use moka::future::Cache;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

/// Result of a [`FixedWindowRateLimiter::check`] call, suitable for `Retry-After` / rate-limit headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub window_secs: u64,
}

/// Atomic fixed-window rate limiter keyed by `(namespace, subject)` without delimiter collisions
/// and using saturating CAS updates (immune to `u32` wraparound under sustained traffic).
pub struct FixedWindowRateLimiter {
    cache: Cache<(String, String), Arc<AtomicU32>>,
    window_secs: u64,
}

impl FixedWindowRateLimiter {
    pub fn new(max_capacity: u64, window: Duration) -> Self {
        Self { cache: Cache::builder().max_capacity(max_capacity).time_to_live(window).build(), window_secs: window.as_secs().max(1) }
    }

    /// Evaluates and atomically increments the counter for `(namespace, subject)` up to `max_requests`.
    pub async fn check(&self, namespace: &str, subject: &str, max_requests: u32) -> RateLimitDecision {
        if max_requests == 0 {
            return RateLimitDecision { allowed: false, remaining: 0, window_secs: self.window_secs };
        }
        let key = (namespace.to_string(), subject.to_string());
        let ctr = self.cache.get_with(key, async { Arc::new(AtomicU32::new(0)) }).await;
        match ctr.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| if cur < max_requests { Some(cur + 1) } else { None }) {
            Ok(prev) => {
                RateLimitDecision { allowed: true, remaining: max_requests.saturating_sub(prev + 1), window_secs: self.window_secs }
            }
            Err(_) => RateLimitDecision { allowed: false, remaining: 0, window_secs: self.window_secs },
        }
    }

    /// Returns `true` if the caller is within `max_requests` for the current window.
    pub async fn allow(&self, namespace: &str, subject: &str, max_requests: u32) -> bool {
        self.check(namespace, subject, max_requests).await.allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rmod::tokio::test(crate = "rmod::tokio")]
    async fn enforces_fixed_window_limit_and_avoids_ipv6_key_collision() {
        let rl = FixedWindowRateLimiter::new(1_000, Duration::from_secs(60));
        let d1 = rl.check("login", "1.2.3.4", 2).await;
        assert!(d1.allowed);
        assert_eq!(d1.remaining, 1);

        let d2 = rl.check("login", "1.2.3.4", 2).await;
        assert!(d2.allowed);
        assert_eq!(d2.remaining, 0);

        let d3 = rl.check("login", "1.2.3.4", 2).await;
        assert!(!d3.allowed);
        assert_eq!(d3.remaining, 0);

        // Distinct subjects and colon-containing tuples must not collide
        assert!(rl.allow("login", "5.6.7.8", 2).await);
        assert!(rl.allow("a:b", "c", 1).await);
        assert!(rl.allow("a", "b:c", 1).await);
        assert!(!rl.allow("zero", "1.2.3.4", 0).await);
    }
}
