//! Accumulates breached storage entries for one watch notification digest.
use std::time::{Duration, Instant};

use sentinel_core::{RiskLevel, TTLReport};

#[derive(Debug)]
pub struct AlertDigest {
    opened_at: Option<Instant>,
    report: Option<TTLReport>,
    max_items: usize,
}

impl AlertDigest {
    pub fn new(max_items: usize) -> Self {
        Self { opened_at: None, report: None, max_items: max_items.max(1) }
    }

    /// Add the currently breaching entries. Entries are keyed by their identifier, so
    /// repeated scans update the latest risk data without inflating the digest count.
    pub fn add(&mut self, report: &TTLReport) {
        let breaches: Vec<_> = report.entries.iter().filter(|entry| entry.status != RiskLevel::Ok).cloned().collect();
        if breaches.is_empty() { return; }
        self.opened_at.get_or_insert_with(Instant::now);
        let digest = self.report.get_or_insert_with(|| {
            let mut digest = report.clone();
            digest.entries.clear();
            digest.overall_status = RiskLevel::Ok;
            digest
        });
        digest.latest_ledger = report.latest_ledger;
        for entry in breaches {
            if let Some(existing) = digest.entries.iter_mut().find(|item| item.key_identifier == entry.key_identifier) {
                *existing = entry;
            } else {
                digest.entries.push(entry);
            }
        }
        digest.overall_status = digest.entries.iter().map(|entry| entry.status).max().unwrap_or(RiskLevel::Ok);
    }

    pub fn is_empty(&self) -> bool { self.report.is_none() }
    pub fn item_count(&self) -> usize { self.report.as_ref().map_or(0, |r| r.entries.len()) }
    pub fn max_reached(&self) -> bool { self.item_count() >= self.max_items }
    pub fn expired(&self, window: Duration) -> bool {
        self.opened_at.is_some_and(|start| start.elapsed() >= window)
    }
    pub fn time_until_expiry(&self, window: Duration) -> Option<Duration> {
        self.opened_at.map(|start| window.saturating_sub(start.elapsed()))
    }
    pub fn take(&mut self) -> Option<TTLReport> {
        self.opened_at = None;
        self.report.take()
    }
}

/// Human-readable digest summary shared by notification adapters.
pub fn summary(report: &TTLReport, max_items: usize) -> String {
    let mut entries: Vec<_> = report.entries.iter().collect();
    entries.sort_by(|a, b| b.status.cmp(&a.status).then(a.remaining_ledgers.cmp(&b.remaining_ledgers)));
    let top = entries.iter().take(max_items).map(|entry| format!("{} ({}, {} ledgers)", entry.key_identifier, entry.status, entry.remaining_ledgers)).collect::<Vec<_>>().join(", ");
    format!("{} breaching entries across contract {} (worst: {}). Top urgent keys: {}", entries.len(), report.contract_id, report.overall_status, top)
}
