//! A PostgreSQL skip recorded by a test makes the build report the backend as unproven.

use xtask::results::{POSTGRES_SKIPPED, unproven};

#[test]
fn no_records_leave_nothing_unproven() {
    let dir = tempfile::tempdir().expect("temp dir");

    assert_eq!(unproven(dir.path()), Ok(Vec::new()));
}

#[test]
fn recorded_postgres_skips_make_the_backend_unproven() {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(
        dir.path().join(POSTGRES_SKIPPED),
        "store_pg::fencing\tinitdb not found in PATH (RTK_ALLOW_SKIP_PG=1)\n\
         canonical::pg\tinitdb not found in PATH (RTK_ALLOW_SKIP_PG=1)\n\
         store_pg::fencing\tinitdb not found in PATH (RTK_ALLOW_SKIP_PG=1)\n",
    )
    .expect("record");

    assert_eq!(
        unproven(dir.path()),
        Ok(vec![
            "PostgreSQL backend: unproven in this build (2 test(s) skipped it under \
             RTK_ALLOW_SKIP_PG=1: canonical::pg, store_pg::fencing)"
                .to_owned()
        ])
    );
}
