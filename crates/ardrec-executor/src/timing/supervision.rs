//! Linux clock observations around an already adopted child; no dispatch.
use rustix::time::{ClockId, clock_gettime};
use serde_json::{Value, json};

const MAX_WIDTH_NS: u64 = 50_000_000;
const UTC_TOLERANCE_NS: i128 = 50_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sample {
    before: u64,
    boot: u64,
    utc: u64,
    after: u64,
}

fn ns(id: ClockId) -> Result<u64, &'static str> {
    let t = clock_gettime(id);
    u64::try_from(i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec))
        .map_err(|_| "clock_range")
}

fn sample() -> Result<Sample, &'static str> {
    Ok(Sample {
        before: ns(ClockId::Monotonic)?,
        boot: ns(ClockId::Boottime)?,
        utc: ns(ClockId::Realtime)?,
        after: ns(ClockId::Monotonic)?,
    })
}

fn boot_id() -> Result<String, &'static str> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "boot_id_unavailable")?;
    let value = raw.trim();
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
    {
        return Err("boot_id_invalid");
    }
    Ok(value.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Review {
    lower: u64,
    upper: u64,
    suspension: (i128, i128),
    utc_drift: (i128, i128),
}

fn review(a: Sample, b: Sample) -> Result<Review, &'static str> {
    let aw = a.after.checked_sub(a.before).ok_or("clock_regression")?;
    let bw = b.after.checked_sub(b.before).ok_or("clock_regression")?;
    if aw > MAX_WIDTH_NS || bw > MAX_WIDTH_NS {
        return Err("sample_too_wide");
    }
    let lower = b.before.checked_sub(a.after).ok_or("clock_overlap")?;
    let upper = b.after.checked_sub(a.before).ok_or("clock_regression")?;
    let elapsed_boot = i128::from(b.boot.checked_sub(a.boot).ok_or("boot_regression")?);
    let utc_delta = i128::from(b.utc) - i128::from(a.utc);
    let uncertainty = i128::from(aw) + i128::from(bw);
    let drift = utc_delta - elapsed_boot;
    Ok(Review {
        lower,
        upper,
        suspension: (
            elapsed_boot - i128::from(upper),
            elapsed_boot - i128::from(lower),
        ),
        utc_drift: (drift - uncertainty, drift + uncertainty),
    })
}

/// Immutable observation of the supervisor interval, not the tool's runtime.
/// The child is already created when adoption occurs. No technical authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    supervisor_pid: u32,
    leader_pid: u32,
    boot_id: String,
    first: Sample,
    last: Sample,
    review: Review,
    terminal: &'static str,
}

impl Observation {
    /// Exact closed interval for elapsed monotonic nanoseconds.
    pub fn elapsed_bounds_ns(&self) -> (u64, u64) {
        (self.review.lower, self.review.upper)
    }

    /// Documentary JSON; signed bounds are decimal strings to retain precision.
    /// No inference of tool start, global cleanup, or physical freshness.
    pub fn document(&self) -> Value {
        let s = &self.review;
        let suspension = if s.suspension.0 > 0 {
            "POSITIVE_LOWER_BOUND"
        } else if s.suspension.1 < 0 {
            "CLOCK_INCONSISTENCY"
        } else {
            "NOT_DETECTED_NOT_EXCLUDED"
        };
        let utc = if s.utc_drift.0 > UTC_TOLERANCE_NS || s.utc_drift.1 < -UTC_TOLERANCE_NS {
            "REVIEW_REQUIRED"
        } else {
            "WITHIN_TOLERANCE_OR_UNCERTAIN"
        };
        let wire = |v: Sample| [v.before, v.boot, v.utc, v.after];
        json!({
            "schema": "ardrec-al04-supervision-interval-1",
            "scope": "ADOPTED_CHILD_OBSERVATION_ONLY",
            "supervisor_pid": self.supervisor_pid,
            "leader_pid": self.leader_pid,
            "boot_id": self.boot_id,
            "adoption_sample_ns": wire(self.first),
            "terminal_sample_ns": wire(self.last),
            "terminal_observation": self.terminal,
            "elapsed_monotonic_bounds_ns": [s.lower, s.upper],
            "suspension_bounds_ns": [s.suspension.0.to_string(), s.suspension.1.to_string()],
            "utc_drift_bounds_ns": [s.utc_drift.0.to_string(), s.utc_drift.1.to_string()],
            "suspension_status": suspension,
            "utc_status": utc,
            "tool_start_accredited": false,
            "tool_duration_accredited": false,
            "physical_freshness_accredited": false,
            "global_cleanup_accredited": false,
            "operational_dispatch": false,
            "p8": "NO-GO"
        })
    }
}

struct Origin {
    pid: u32,
    leader_pid: u32,
    boot_id: String,
    first: Sample,
}

pub(crate) struct Capture(Result<Origin, &'static str>);

impl Capture {
    pub(crate) fn start(leader_pid: u32) -> Self {
        Self((|| {
            Ok(Origin {
                pid: std::process::id(),
                leader_pid,
                boot_id: boot_id()?,
                first: sample()?,
            })
        })())
    }

    pub(crate) fn finish(&self, terminal: &'static str) -> Result<Observation, &'static str> {
        let origin = self.0.as_ref().map_err(|e| *e)?;
        if origin.pid != std::process::id() {
            return Err("clock_origin_changed");
        }
        let last = sample()?;
        if origin.boot_id != boot_id()? {
            return Err("boot_identity_changed");
        }
        let checked = review(origin.first, last)?;
        Ok(Observation {
            supervisor_pid: origin.pid,
            leader_pid: origin.leader_pid,
            boot_id: origin.boot_id.clone(),
            first: origin.first,
            last,
            review: checked,
            terminal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(m: u64, b: u64, r: u64, width: u64) -> Sample {
        Sample {
            before: m,
            boot: b,
            utc: r,
            after: m + width,
        }
    }

    #[test]
    fn exact_interval_bounds() {
        let r = review(s(100, 200, 300, 10), s(200, 300, 400, 10)).unwrap();
        assert_eq!((r.lower, r.upper), (90, 110));
        assert_eq!(r.suspension, (-10, 10));
        assert_eq!(r.utc_drift, (-20, 20));
    }

    #[test]
    fn suspend_and_utc_jump_are_distinct() {
        let r = review(s(100, 200, 300, 10), s(200, 400, 50, 10)).unwrap();
        assert_eq!(r.suspension, (90, 110));
        assert_eq!(r.utc_drift, (-470, -430));
    }

    #[test]
    fn invalid_intervals_rejected() {
        let a = s(100, 200, 300, 10);
        assert_eq!(review(a, s(105, 300, 400, 10)), Err("clock_overlap"));
        assert_eq!(review(a, s(200, 199, 400, 10)), Err("boot_regression"));
        assert_eq!(
            review(a, s(200, 300, 400, MAX_WIDTH_NS + 1)),
            Err("sample_too_wide")
        );
        assert_eq!(
            review(
                a,
                Sample {
                    after: 199,
                    ..s(200, 300, 400, 10)
                }
            ),
            Err("clock_regression")
        );
    }

    #[test]
    fn changed_process_is_not_promoted() {
        let capture = Capture(Ok(Origin {
            pid: std::process::id().wrapping_add(1),
            leader_pid: 123,
            boot_id: String::new(),
            first: s(100, 200, 300, 10),
        }));
        assert_eq!(capture.finish("LEADER_EXITED"), Err("clock_origin_changed"));
    }

    #[test]
    fn changed_boot_is_not_promoted() {
        let capture = Capture(Ok(Origin {
            pid: std::process::id(),
            leader_pid: 123,
            boot_id: String::new(),
            first: s(100, 200, 300, 10),
        }));
        assert_eq!(
            capture.finish("LEADER_EXITED"),
            Err("boot_identity_changed")
        );
    }

    #[test]
    fn failed_origin_is_not_promoted() {
        assert_eq!(
            Capture(Err("fixture_unavailable")).finish("LEADER_EXITED"),
            Err("fixture_unavailable")
        );
    }
}
