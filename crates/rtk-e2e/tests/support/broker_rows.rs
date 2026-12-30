//! PRD §3.3. Inspect logical broker records, including SQLite overflow and PostgreSQL TOAST.
use crate::common::{Env, Stores};
use rtk_types::SpaceId;

#[path = "../../../rtk-sdk/tests/common/sqlite_rows.rs"]
mod sqlite_rows;

pub async fn inspect(env: &Env, space: SpaceId, mut visit: impl FnMut(&str, &str, &[Vec<u8>])) {
    let stores = Stores::main(env);
    for (store, table) in [
        (&stores.primary, "space_log"),
        (&stores.authority, "journal_entries"),
        (&stores.evidence, "journal_entries"),
    ] {
        let key = if table == "space_log" {
            space.as_bytes().to_vec()
        } else {
            rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap()
        };
        let mut found = false;
        let mut check = |name: &str, values: Vec<Vec<u8>>| {
            if name == table && values[0] == key {
                found = true;
            }
            visit(store, name, &values);
        };
        if let Some(pg) = &env.pg {
            let db = pg.cluster.connect(store).await;
            for t in db
                .query(
                    "SELECT tablename FROM pg_tables WHERE schemaname='public'",
                    &[],
                )
                .await
                .unwrap()
            {
                let name: String = t.get(0);
                let sql = format!("SELECT * FROM public.{}", sqlite_rows::identifier(&name));
                for row in db.query(&sql, &[]).await.unwrap() {
                    let values = row
                        .columns()
                        .iter()
                        .enumerate()
                        .map(|(i, col)| {
                            use tokio_postgres::types::Type;
                            match *col.type_() {
                                Type::BYTEA => row.get::<_, Option<Vec<u8>>>(i).unwrap_or_default(),
                                Type::TEXT | Type::VARCHAR => row
                                    .get::<_, Option<String>>(i)
                                    .unwrap_or_default()
                                    .into_bytes(),
                                Type::INT8 | Type::INT4 | Type::INT2 | Type::BOOL => Vec::new(),
                                _ => panic!("unexamined column {name}.{}", col.name()),
                            }
                        })
                        .collect();
                    check(&name, values);
                }
            }
        } else {
            sqlite_rows::inspect(&env.path(store), check);
        }
        assert!(found, "missing space in {store}.{table}");
    }
}
