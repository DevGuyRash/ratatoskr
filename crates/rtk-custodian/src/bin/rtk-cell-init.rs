//! PID 1 of a T-CELL veiled cell (PRD §7.11 T-CELL): see `rtk_custodian::cell_guest`.
#![forbid(unsafe_code)]

fn main() {
    #[cfg(target_os = "linux")]
    rtk_custodian::cell_guest::main();
}
