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

/// Atomic fixed-window rate limiter keyed by `(namespace, subject)`.
pub struct FixedWindowRateLimiter {
    cache: Cache<String, Arc<AtomicU32>>,
}

impl FixedWindowRateLimiter {
    pub fn new(max_capacity: u64, window: Duration) -> Self {
        Self { cache: Cache::builder().max_capacity(max_capacity).time_to_live(window).build() }
    }

    /// Returns `true` if the caller is within `max_requests` for the current window.
    pub async fn allow(&self, namespace: &str, subject: &str, max_requests: u32) -> bool {
        let key = format!("{}:{}", namespace, subject);
        let ctr = self.cache.get_with(key, async { Arc::new(AtomicU32::new(0)) }).await;
        ctr.fetch_add(1, Ordering::Relaxed) < max_requests
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rmod::tokio::test(crate = "rmod::tokio")]
    async fn enforces_fixed_window_limit() {
        let rl = FixedWindowRateLimiter::new(1_000, Duration::from_secs(60));
        assert!(rl.allow("login", "1.2.3.4", 2).await);
        assert!(rl.allow("login", "1.2.3.4", 2).await);
        assert!(!rl.allow("login", "1.2.3.4", 2).await);
        assert!(rl.allow("login", "5.6.7.8", 2).await);
    }
}
