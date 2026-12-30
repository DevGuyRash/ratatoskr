//! PRD §3.3. Inspect stored values through a read transaction so overflow pages are reassembled.
pub fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn inspect(path: &std::path::Path, mut check: impl FnMut(&str, Vec<Vec<u8>>)) {
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    db.execute_batch("BEGIN").unwrap();
    let mut tables = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
        .unwrap();
    for name in tables.query_map([], |row| row.get::<_, String>(0)).unwrap() {
        let name = name.unwrap();
        let mut query = db
            .prepare(&format!("SELECT * FROM {}", identifier(&name)))
            .unwrap();
        let mut rows = query.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values = (0..row.as_ref().column_count())
                .map(|i| {
                    use rusqlite::types::ValueRef;
                    match row.get_ref(i).unwrap() {
                        ValueRef::Blob(data) | ValueRef::Text(data) => data.to_vec(),
                        _ => Vec::new(),
                    }
                })
                .collect();
            check(&name, values);
        }
    }
}
