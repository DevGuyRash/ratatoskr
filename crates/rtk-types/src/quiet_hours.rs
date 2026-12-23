//! The quiet hours a principal declares for its wakes (PRD §11.2).
use serde::{Deserialize, Serialize};

use crate::WakeLevel;

/// When a principal does not want to be woken (§11.2): one stretch of every day on its own clock,
/// and the highest wake that still gets through in it. The broker computes grants from it, so it
/// is disclosed to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuietHours {
    /// The first quiet minute of the day.
    pub from_minute: u16,
    /// The first minute after it; before `from_minute` when the stretch passes midnight.
    pub until_minute: u16,
    /// The principal's clock, in minutes east of UTC.
    pub utc_offset_minutes: i16,
    /// The highest wake level granted meanwhile.
    pub ceiling: WakeLevel,
}
impl QuietHours {
    /// Minutes in a day.
    pub const DAY: u16 = 24 * 60;

    /// Whether the times are times of day, the stretch is not empty, the offset is one a clock
    /// has, and the ceiling withholds something.
    pub fn is_valid(&self) -> bool {
        self.from_minute < Self::DAY
            && self.until_minute < Self::DAY
            && self.from_minute != self.until_minute
            && self.utc_offset_minutes.unsigned_abs() <= 14 * 60
            && self.ceiling < WakeLevel::Interrupt
    }
}
