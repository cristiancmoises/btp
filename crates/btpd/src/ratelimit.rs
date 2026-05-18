//! Token-bucket rate limiter per source IP.
//!
//! Closes audit finding LOW-6. Each new connection consumes one token
//! from the bucket associated with its source IP. Buckets refill at a
//! configurable rate up to a maximum capacity. When a bucket is empty
//! the connection is refused before any protocol work begins.
//!
//! Per-IP state is held in a `Mutex<HashMap<IpAddr, Bucket>>`. The
//! daemon trims entries idle for more than `prune_idle_secs` once per
//! `prune_every_secs` to keep the map bounded under sustained scanning.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Bucket key. IPv4 addresses key per /32 (the full address); IPv6
/// addresses key per /64. Closes audit INFO-3: a single IPv6 customer
/// allocation is typically /64, and per-/128 bucketing lets one
/// attacker cycle 2^64 source addresses to evade the rate limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpKey {
    V4([u8; 4]),
    V6Prefix64([u8; 8]),
}

impl IpKey {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => IpKey::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let o = v6.octets();
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&o[..8]);
                IpKey::V6Prefix64(prefix)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct LimitConfig {
    /// Maximum tokens in a bucket. Bursts up to this size are allowed.
    pub burst: u32,
    /// Tokens added per second, fractional.
    pub refill_per_sec: f64,
    /// Idle time before a bucket is eligible for pruning.
    pub prune_idle_secs: u64,
}

impl Default for LimitConfig {
    fn default() -> Self {
        // Defaults aimed at a public-facing daemon: 10 burst, 1 RPS sustained.
        Self {
            burst: 10,
            refill_per_sec: 1.0,
            prune_idle_secs: 300,
        }
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    cfg: LimitConfig,
    state: Mutex<HashMap<IpKey, Bucket>>,
}

impl RateLimiter {
    pub fn new(cfg: LimitConfig) -> Self {
        Self {
            cfg,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Returns true if this connection is permitted (one token taken).
    /// Returns false if the source's bucket is empty.
    pub fn admit(&self, ip: IpAddr) -> bool {
        let key = IpKey::from_ip(ip);
        let now = Instant::now();
        let mut g = self.state.lock().expect("poisoned");
        let entry = g.entry(key).or_insert(Bucket {
            tokens: self.cfg.burst as f64,
            last: now,
        });
        // Refill since last visit, capped at burst.
        let elapsed = now.duration_since(entry.last).as_secs_f64();
        entry.tokens =
            (entry.tokens + elapsed * self.cfg.refill_per_sec).min(self.cfg.burst as f64);
        entry.last = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Drop entries idle for more than `cfg.prune_idle_secs`. Call
    /// periodically from a maintenance thread.
    pub fn prune(&self) {
        let now = Instant::now();
        let idle = std::time::Duration::from_secs(self.cfg.prune_idle_secs);
        let mut g = self.state.lock().expect("poisoned");
        g.retain(|_, b| now.duration_since(b.last) < idle);
    }

    /// Diagnostic: number of distinct IPs currently tracked.
    pub fn tracked(&self) -> usize {
        self.state.lock().expect("poisoned").len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(x: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, x))
    }

    #[test]
    fn admits_up_to_burst_then_denies() {
        let r = RateLimiter::new(LimitConfig {
            burst: 3,
            refill_per_sec: 0.0,
            prune_idle_secs: 60,
        });
        let a = ip(1);
        assert!(r.admit(a));
        assert!(r.admit(a));
        assert!(r.admit(a));
        assert!(!r.admit(a));
    }

    #[test]
    fn refills_over_time() {
        let r = RateLimiter::new(LimitConfig {
            burst: 1,
            refill_per_sec: 100.0,
            prune_idle_secs: 60,
        });
        let a = ip(2);
        assert!(r.admit(a));
        assert!(!r.admit(a));
        std::thread::sleep(std::time::Duration::from_millis(50));
        // 50ms * 100 tps = 5 tokens, capped at burst=1
        assert!(r.admit(a));
    }

    #[test]
    fn separate_ips_have_separate_buckets() {
        let r = RateLimiter::new(LimitConfig {
            burst: 1,
            refill_per_sec: 0.0,
            prune_idle_secs: 60,
        });
        let a = ip(3);
        let b = ip(4);
        assert!(r.admit(a));
        assert!(!r.admit(a));
        assert!(r.admit(b));
        assert!(!r.admit(b));
    }

    #[test]
    fn ipv6_within_same_64_share_bucket() {
        // Closes audit INFO-3. Two distinct IPv6 addresses sharing
        // the upper /64 must be treated as one source.
        use std::net::Ipv6Addr;
        let r = RateLimiter::new(LimitConfig {
            burst: 1,
            refill_per_sec: 0.0,
            prune_idle_secs: 60,
        });
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        assert!(r.admit(a));
        assert!(
            !r.admit(b),
            "different /128 in the same /64 must share the bucket"
        );
    }

    #[test]
    fn ipv6_different_64_have_separate_buckets() {
        // Counterpart to the test above: addresses in different /64s
        // must NOT collide. Boundary case: bit 64 differs.
        use std::net::Ipv6Addr;
        let r = RateLimiter::new(LimitConfig {
            burst: 1,
            refill_per_sec: 0.0,
            prune_idle_secs: 60,
        });
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1));
        assert!(r.admit(a));
        assert!(r.admit(b), "different /64 must have separate buckets");
    }

    #[test]
    fn prune_removes_idle_entries() {
        let r = RateLimiter::new(LimitConfig {
            burst: 1,
            refill_per_sec: 0.0,
            prune_idle_secs: 0,
        });
        r.admit(ip(5));
        r.admit(ip(6));
        assert_eq!(r.tracked(), 2);
        std::thread::sleep(std::time::Duration::from_millis(5));
        r.prune();
        assert_eq!(r.tracked(), 0);
    }
}
