//! Per-device adaptive SNMP controller.
//! Tracks EWMA RTT, consecutive clean rounds, retries, and dynamically adjusts
//! GETBULK `max-repetitions` and per-packet timeout per device.

use dashmap::DashMap;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AdaptiveBounds {
    pub initial_max_repeaters: u16,
    pub min_max_repeaters: u16,
    pub max_max_repeaters: u16,
    pub min_timeout_ms: u64,
    pub max_timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DeviceSnmpProfile {
    pub max_repeaters: u16,
    pub ewma_rtt_ms: f64,
    pub clean_rounds: u32,
    pub total_timeouts: u64,
    pub total_too_big: u64,
}

impl DeviceSnmpProfile {
    pub fn new(bounds: &AdaptiveBounds) -> Self {
        Self {
            max_repeaters: bounds.initial_max_repeaters,
            ewma_rtt_ms: 50.0,
            clean_rounds: 0,
            total_timeouts: 0,
            total_too_big: 0,
        }
    }

    /// Adaptive timeout: 4x EWMA RTT + 200ms margin, clamped to configured bounds.
    pub fn timeout(&self, bounds: &AdaptiveBounds, device_override_ms: Option<u64>) -> Duration {
        if let Some(ov) = device_override_ms.filter(|&v| v > 0) {
            return Duration::from_millis(ov.clamp(bounds.min_timeout_ms, bounds.max_timeout_ms));
        }
        let target = ((self.ewma_rtt_ms * 4.0) + 200.0) as u64;
        Duration::from_millis(target.clamp(bounds.min_timeout_ms, bounds.max_timeout_ms))
    }

    /// Record a successful packet exchange. Gently ramps `max_repeaters` up on consistently fast responses.
    pub fn on_success(&mut self, rtt_ms: f64, bounds: &AdaptiveBounds) {
        const ALPHA: f64 = 0.25;
        self.ewma_rtt_ms = (ALPHA * rtt_ms) + ((1.0 - ALPHA) * self.ewma_rtt_ms);
        self.clean_rounds = self.clean_rounds.saturating_add(1);

        // After 5 consecutive clean responses with low RTT, step max_repeaters up slowly
        if self.clean_rounds >= 5
            && self.ewma_rtt_ms < 250.0
            && self.max_repeaters < bounds.max_max_repeaters
        {
            self.max_repeaters = (self.max_repeaters + 4).min(bounds.max_max_repeaters);
            self.clean_rounds = 0;
        }
    }

    /// Record a `tooBig` response (SNMP error-status 1): immediately halve max-repetitions.
    pub fn on_too_big(&mut self, bounds: &AdaptiveBounds) {
        self.total_too_big += 1;
        self.clean_rounds = 0;
        self.max_repeaters = (self.max_repeaters / 2).max(bounds.min_max_repeaters);
    }

    /// Record a UDP timeout/retry: back off max-repetitions (often caused by fragmented large UDP PDUs).
    pub fn on_timeout(&mut self, bounds: &AdaptiveBounds) {
        self.total_timeouts += 1;
        self.clean_rounds = 0;
        self.ewma_rtt_ms = (self.ewma_rtt_ms * 1.5).min(bounds.max_timeout_ms as f64);
        self.max_repeaters = ((self.max_repeaters * 2) / 3).max(bounds.min_max_repeaters);
    }
}

pub struct AdaptiveRegistry {
    bounds: AdaptiveBounds,
    profiles: DashMap<u32, DeviceSnmpProfile>,
}

impl AdaptiveRegistry {
    pub fn new(bounds: AdaptiveBounds) -> Self {
        Self {
            bounds,
            profiles: DashMap::new(),
        }
    }

    pub fn bounds(&self) -> &AdaptiveBounds {
        &self.bounds
    }

    pub fn snapshot(&self, device_id: u32) -> DeviceSnmpProfile {
        self.profiles
            .entry(device_id)
            .or_insert_with(|| DeviceSnmpProfile::new(&self.bounds))
            .clone()
    }

    pub fn on_success(&self, device_id: u32, rtt_ms: f64) {
        let mut entry = self
            .profiles
            .entry(device_id)
            .or_insert_with(|| DeviceSnmpProfile::new(&self.bounds));
        entry.on_success(rtt_ms, &self.bounds);
    }

    pub fn on_too_big(&self, device_id: u32) -> u16 {
        let mut entry = self
            .profiles
            .entry(device_id)
            .or_insert_with(|| DeviceSnmpProfile::new(&self.bounds));
        entry.on_too_big(&self.bounds);
        entry.max_repeaters
    }

    pub fn on_timeout(&self, device_id: u32) -> u16 {
        let mut entry = self
            .profiles
            .entry(device_id)
            .or_insert_with(|| DeviceSnmpProfile::new(&self.bounds));
        entry.on_timeout(&self.bounds);
        entry.max_repeaters
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_backoff_and_recovery() {
        let reg = AdaptiveRegistry::new(AdaptiveBounds {
            initial_max_repeaters: 40,
            min_max_repeaters: 5,
            max_max_repeaters: 64,
            min_timeout_ms: 500,
            max_timeout_ms: 5000,
        });

        assert_eq!(reg.snapshot(1).max_repeaters, 40);
        // TooBig immediately halves
        assert_eq!(reg.on_too_big(1), 20);
        // Timeout scales down by 2/3
        assert_eq!(reg.on_timeout(1), 13);
        // Five fast clean rounds step max_repeaters back up by 4
        for _ in 0..5 {
            reg.on_success(1, 12.0);
        }
        assert_eq!(reg.snapshot(1).max_repeaters, 17);
    }
}
