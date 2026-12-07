// SPDX-License-Identifier: MPL-2.0

use std::time::Duration;

pub type Hop = (usize, [u8; 6]);

const MAX_PATHS: usize = 32;
const UNKNOWN_DIRECT: u64 = 50_000;
const UNKNOWN_RELAY: u64 = 150_000;

struct Quality {
    hop: Hop,
    rtt_us: u64,
    variation_us: u64,
    penalty: u64,
    samples: u32,
    bytes: u64,
    elapsed_us: u64,
}

#[derive(Default)]
pub struct Paths {
    entries: Vec<Quality>,
    cursor: usize,
}

impl Paths {
    fn entry(&mut self, hop: Hop) -> &mut Quality {
        if let Some(index) = self.entries.iter().position(|entry| entry.hop == hop) {
            return &mut self.entries[index];
        }
        if self.entries.len() == MAX_PATHS {
            self.entries.remove(0);
        }
        self.entries.push(Quality {
            hop,
            rtt_us: 0,
            variation_us: 0,
            penalty: 0,
            samples: 0,
            bytes: 0,
            elapsed_us: 0,
        });
        self.entries.last_mut().unwrap()
    }

    pub fn success(&mut self, hop: Hop, elapsed: Duration, bytes: usize) {
        let sample = elapsed.as_micros().clamp(1, 3_000_000) as u64;
        let entry = self.entry(hop);
        entry.variation_us = if entry.samples == 0 {
            sample / 2
        } else {
            (entry.variation_us * 3 + entry.rtt_us.abs_diff(sample)) / 4
        };
        entry.rtt_us = if entry.samples == 0 {
            sample
        } else {
            (entry.rtt_us * 7 + sample) / 8
        };
        entry.samples = entry.samples.saturating_add(1);
        entry.penalty /= 2;
        entry.bytes = entry.bytes.saturating_add(bytes as u64);
        entry.elapsed_us = entry.elapsed_us.saturating_add(sample);
    }

    pub fn timeout(&self, hop: Option<Hop>) -> Duration {
        let Some(entry) = self
            .entries
            .iter()
            .find(|entry| Some(entry.hop) == hop && entry.samples >= 4)
        else {
            return Duration::from_secs(3);
        };
        Duration::from_micros((entry.rtt_us + 4 * entry.variation_us).clamp(400_000, 3_000_000))
    }

    pub fn report(&self) {
        for entry in &self.entries {
            let rate = entry.bytes as f64 * 1_000_000.0 / entry.elapsed_us.max(1) as f64 / 1024.0;
            eprintln!(
                "Path {} via {:02x?}: RTT {:.2} ms | ACK samples {} | service rate {:.1} KiB/s | penalty {} ms",
                entry.hop.0,
                entry.hop.1,
                entry.rtt_us as f64 / 1000.0,
                entry.samples,
                rate,
                entry.penalty / 1000
            );
        }
    }

    pub fn failure(&mut self, hop: Hop) {
        let entry = self.entry(hop);
        entry.penalty = (entry.penalty + 500_000).min(3_000_000);
    }

    pub fn choose(
        &mut self,
        candidates: &[(Hop, bool)],
        sequence: usize,
        explore: bool,
        occupied: &[(Hop, usize)],
    ) -> Option<Hop> {
        if candidates.is_empty() {
            return None;
        }
        if explore && sequence > 0 && sequence & 127 == 0 {
            for entry in &mut self.entries {
                entry.penalty /= 2;
            }
        }
        // Explore candidates periodically when the caller permits exploration.
        if explore && sequence > 0 && sequence & 15 == 0 {
            self.cursor = self.cursor.wrapping_add(1);
            let hop = candidates[self.cursor % candidates.len()].0;
            if !self
                .entries
                .iter()
                .any(|entry| entry.hop == hop && entry.penalty >= 500_000)
            {
                return Some(hop);
            }
        }
        candidates
            .iter()
            .min_by_key(|(hop, direct)| {
                let default = if *direct {
                    UNKNOWN_DIRECT
                } else {
                    UNKNOWN_RELAY
                };
                self.entries
                    .iter()
                    .find(|entry| entry.hop == *hop)
                    .map_or(default, |entry| {
                        let rtt = if entry.samples == 0 {
                            default
                        } else {
                            entry.rtt_us
                        };
                        let queued = occupied
                            .iter()
                            .find(|(candidate, _)| candidate == hop)
                            .map_or(0, |(_, count)| *count as u64);
                        rtt * (queued + 1) + entry.penalty
                    })
            })
            .map(|(hop, _)| *hop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_is_bounded_and_requires_samples() {
        let a = (0, [1; 6]);
        let mut paths = Paths::default();
        assert_eq!(paths.timeout(Some(a)), Duration::from_secs(3));
        for _ in 0..4 {
            paths.success(a, Duration::from_millis(5), 1024);
        }
        assert_eq!(paths.timeout(Some(a)), Duration::from_millis(400));
        paths.success(a, Duration::from_secs(3), 1024);
        assert!(paths.timeout(Some(a)) > Duration::from_millis(400));
        assert!(paths.timeout(Some(a)) <= Duration::from_secs(3));
        assert_eq!(paths.timeout(None), Duration::from_secs(3));
    }

    #[test]
    fn prefers_measured_fast_path_and_avoids_failure() {
        let a = (0, [1; 6]);
        let b = (1, [2; 6]);
        let candidates = [(a, true), (b, false)];
        let mut paths = Paths::default();
        assert_eq!(paths.choose(&candidates, 0, true, &[]), Some(a));
        paths.success(a, Duration::from_millis(80), 1024);
        paths.success(b, Duration::from_millis(10), 1024);
        assert_eq!(paths.choose(&candidates, 1, true, &[]), Some(b));
        assert_eq!(paths.choose(&candidates, 2, false, &[(b, 8)]), Some(a));
        paths.failure(b);
        assert_eq!(paths.choose(&candidates, 2, false, &[]), Some(a));
        assert_eq!(paths.choose(&candidates, 16, true, &[]), Some(a));
    }
}
