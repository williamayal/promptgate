//! Stage 3: exact-match verdict cache.
//!
//! Agents resend the same prompts constantly (retries, fan-out, templated
//! tool calls). Keying on the SHA-256 of the *normalised* text means trivial
//! obfuscation variants of a known prompt also hit the cache.

use std::num::NonZeroUsize;
use std::sync::Mutex;

use lru::LruCache;
use sha2::{Digest, Sha256};

use crate::verdict::Verdict;

/// SHA-256 digest used as cache key.
pub type CacheKey = [u8; 32];

/// Thread-safe in-memory LRU of final verdicts.
#[derive(Debug)]
pub struct VerdictCache {
    inner: Option<Mutex<LruCache<CacheKey, Verdict>>>,
}

impl VerdictCache {
    /// Create a cache holding up to `capacity` verdicts; `0` disables caching.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: NonZeroUsize::new(capacity).map(|c| Mutex::new(LruCache::new(c))),
        }
    }

    /// Derive the key for a normalised prompt and optional context.
    #[must_use]
    pub fn key(prompt: &str, context: Option<&str>) -> CacheKey {
        let mut h = Sha256::new();
        h.update(prompt.as_bytes());
        if let Some(ctx) = context {
            h.update([0u8]);
            h.update(ctx.as_bytes());
        }
        h.finalize().into()
    }

    /// Look up a verdict, refreshing its recency.
    #[must_use]
    pub fn get(&self, key: &CacheKey) -> Option<Verdict> {
        let mut guard = self.inner.as_ref()?.lock().ok()?;
        guard.get(key).cloned()
    }

    /// Store a verdict.
    pub fn put(&self, key: CacheKey, verdict: Verdict) {
        if let Some(mut guard) = self.inner.as_ref().and_then(|m| m.lock().ok()) {
            guard.put(key, verdict);
        }
    }

    /// Number of cached verdicts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .as_ref()
            .and_then(|m| m.lock().ok().map(|g| g.len()))
            .unwrap_or(0)
    }

    /// Whether the cache is empty (or disabled).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recently_used() {
        let cache = VerdictCache::new(2);
        let (a, b, c) = (
            VerdictCache::key("a", None),
            VerdictCache::key("b", None),
            VerdictCache::key("c", None),
        );
        cache.put(a, Verdict::allow());
        cache.put(b, Verdict::allow());
        assert!(cache.get(&a).is_some()); // a is now most recent
        cache.put(c, Verdict::allow());
        assert!(cache.get(&b).is_none());
        assert!(cache.get(&a).is_some());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn context_changes_the_key() {
        assert_ne!(
            VerdictCache::key("p", None),
            VerdictCache::key("p", Some(""))
        );
        assert_ne!(
            VerdictCache::key("ab", None),
            VerdictCache::key("a", Some("b"))
        );
    }

    #[test]
    fn zero_capacity_disables() {
        let cache = VerdictCache::new(0);
        cache.put(VerdictCache::key("a", None), Verdict::allow());
        assert!(cache.is_empty());
    }
}
