//! Resource manager decisions (M3).
//!
//! Pure decision logic; OS priority/JobObject application lives in win32.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemLoad {
    pub cpu_percent: u8,
    pub on_battery: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourcePolicy {
    pub max_workers: usize,
    pub pause_cpu_percent: u8,
    pub resume_cpu_percent: u8,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            max_workers: 2,
            pause_cpu_percent: 85,
            resume_cpu_percent: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanBudgetDecision {
    /// Run with this many workers.
    Run { workers: usize },
    /// Pause background scanning.
    Pause,
}

pub fn decide_scan_budget(
    policy: ResourcePolicy,
    load: SystemLoad,
    high_cpu_sustained: bool,
    low_cpu_sustained: bool,
) -> ScanBudgetDecision {
    let max = policy.max_workers.max(1);
    if load.on_battery {
        return ScanBudgetDecision::Run { workers: 1 };
    }
    if high_cpu_sustained && load.cpu_percent >= policy.pause_cpu_percent {
        return ScanBudgetDecision::Pause;
    }
    if low_cpu_sustained || load.cpu_percent <= policy.resume_cpu_percent {
        return ScanBudgetDecision::Run { workers: max };
    }
    // middle band: keep running but conservative
    ScanBudgetDecision::Run {
        workers: 1.max(max / 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_on_sustained_high_cpu() {
        let p = ResourcePolicy::default();
        let d = decide_scan_budget(
            p,
            SystemLoad {
                cpu_percent: 90,
                on_battery: false,
            },
            true,
            false,
        );
        assert_eq!(d, ScanBudgetDecision::Pause);
    }

    #[test]
    fn resumes_when_low() {
        let p = ResourcePolicy::default();
        let d = decide_scan_budget(
            p,
            SystemLoad {
                cpu_percent: 20,
                on_battery: false,
            },
            false,
            true,
        );
        assert_eq!(d, ScanBudgetDecision::Run { workers: 2 });
    }

    #[test]
    fn battery_limits_to_one() {
        let p = ResourcePolicy {
            max_workers: 4,
            ..ResourcePolicy::default()
        };
        let d = decide_scan_budget(
            p,
            SystemLoad {
                cpu_percent: 10,
                on_battery: true,
            },
            false,
            true,
        );
        assert_eq!(d, ScanBudgetDecision::Run { workers: 1 });
    }
}
