//! Scan scheduler (M3).

use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTask {
    pub name: String,
    pub interval: Duration,
    pub last_run_ms: Option<u64>,
}

impl ScheduledTask {
    pub fn new(name: impl Into<String>, interval: Duration) -> Self {
        Self {
            name: name.into(),
            interval,
            last_run_ms: None,
        }
    }

    pub fn is_due(&self, now_ms: u64) -> bool {
        match self.last_run_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= self.interval.as_millis() as u64,
        }
    }

    pub fn mark_ran(&mut self, now_ms: u64) {
        self.last_run_ms = Some(now_ms);
    }
}

#[derive(Debug, Default)]
pub struct Scheduler {
    tasks: Vec<ScheduledTask>,
}

impl Scheduler {
    pub fn new() -> Self {
        Self { tasks: Vec::new() }
    }
    pub fn add(&mut self, task: ScheduledTask) {
        self.tasks.push(task);
    }

    /// Return names of due tasks (does not mark them run).
    pub fn due(&self, now_ms: u64) -> Vec<String> {
        self.tasks
            .iter()
            .filter(|t| t.is_due(now_ms))
            .map(|t| t.name.clone())
            .collect()
    }

    pub fn mark_ran(&mut self, name: &str, now_ms: u64) {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.name == name) {
            t.mark_ran(now_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_on_first_run_then_after_interval() {
        let mut s = Scheduler::new();
        s.add(ScheduledTask::new("quick", Duration::from_secs(60)));
        assert_eq!(s.due(0), vec!["quick".to_string()]);
        s.mark_ran("quick", 0);
        assert!(s.due(30_000).is_empty());
        assert_eq!(s.due(60_000), vec!["quick".to_string()]);
    }

    #[test]
    fn does_not_double_run_when_not_marked() {
        let mut s = Scheduler::new();
        s.add(ScheduledTask::new("quick", Duration::from_secs(60)));
        assert_eq!(s.due(0).len(), 1);
        // not marked: still due (caller controls), but mark prevents repeat
        s.mark_ran("quick", 0);
        assert!(s.due(1).is_empty());
    }
}
