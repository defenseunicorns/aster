use tokio::time::Instant;

use super::{ProgressReport, ProgressState, message::validate_report};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReporterView {
    pub(crate) identity: [u8; 32],
    pub(crate) percent: u8,
    pub(crate) state: ProgressState,
    pub(crate) reason: Option<super::ProgressReason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReporterEntry {
    identity: [u8; 32],
    sequence: u64,
    report: ProgressReport,
    deadline: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReporterCollection {
    capacity: usize,
    entries: Vec<ReporterEntry>,
    saturated_until: Option<Instant>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReporterSummary {
    pub(crate) reporters: Vec<ReporterView>,
    pub(crate) saturated: bool,
    pub(crate) has_more: bool,
}

impl ReporterCollection {
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
            saturated_until: None,
        }
    }

    pub(crate) fn apply(
        &mut self,
        identity: [u8; 32],
        sequence: u64,
        report: ProgressReport,
        deadline: Instant,
    ) -> bool {
        if sequence == 0 || validate_report(report).is_err() {
            return false;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.identity == identity)
        {
            if sequence <= entry.sequence
                || entry.report.state == ProgressState::Complete
                || report.percent < entry.report.percent
                || report == entry.report
            {
                return false;
            }
            entry.sequence = sequence;
            entry.report = report;
            entry.deadline = deadline;
            return true;
        }
        if self.entries.len() >= self.capacity {
            self.saturated_until = Some(
                self.saturated_until
                    .map_or(deadline, |current| current.max(deadline)),
            );
            return false;
        }
        self.entries.push(ReporterEntry {
            identity,
            sequence,
            report,
            deadline,
        });
        true
    }

    #[cfg(test)]
    pub(crate) fn view(&mut self, now: Instant) -> Vec<ReporterView> {
        self.summary(now).reporters
    }

    #[cfg(test)]
    pub(crate) fn is_saturated(&mut self, now: Instant) -> bool {
        self.remove_expired(now);
        self.saturated_until.is_some()
    }

    pub(super) fn summary(&mut self, now: Instant) -> ReporterSummary {
        self.remove_expired(now);
        let reporters = self
            .entries
            .iter()
            .map(|entry| ReporterView {
                identity: entry.identity,
                percent: entry.report.percent,
                state: entry.report.state,
                reason: entry.report.reason,
            })
            .collect();
        ReporterSummary {
            reporters,
            saturated: self.saturated_until.is_some(),
            has_more: false,
        }
    }

    fn remove_expired(&mut self, now: Instant) {
        self.entries.retain(|entry| entry.deadline > now);
        if self.saturated_until.is_some_and(|deadline| deadline <= now) {
            self.saturated_until = None;
        }
    }
}
