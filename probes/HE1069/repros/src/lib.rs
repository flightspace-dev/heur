#![allow(dead_code)]
use std::collections::HashMap;
use std::io;

pub struct Store;
impl Store {
    fn get(&self, _id: i32) -> io::Result<Option<String>> {
        Err(io::Error::other("fault"))
    }
    fn get_including_deleted(&self, id: i32) -> io::Result<Option<String>> {
        self.get(id)
    }
    fn find(&self, _source: &str, _eid: &str) -> io::Result<Option<String>> {
        self.get(0)
    }
    fn lock_conn(&self) -> io::Result<rusqlite::Connection> {
        Err(io::Error::other("fault"))
    }
}
fn file_fallback() -> io::Result<String> {
    Ok("markdown fallback".into())
}
fn prefix_map(conn: &rusqlite::Connection) -> rusqlite::Result<HashMap<String, String>> {
    let mut stmt = conn.prepare("SELECT source, prefix FROM prefixes")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect();
    rows
}

// HE1069-01: Err and Ok(None) share a wildcard fallback.
pub fn he1069_01_show_task(store: &Store, id: i32) -> io::Result<String> {
    let task = match store.get(id) {
        Ok(Some(task)) => task,
        _ => file_fallback()?,
    };
    Ok(task)
}

// HE1069-02: two errors collapse into the hard-delete/continue path.
pub fn he1069_02_project_rows(store: &Store, row_ids: Vec<i32>) -> Vec<(String, bool)> {
    let mut output = Vec::new();
    for row_id in row_ids {
        let Some(row) = store
            .get(row_id)
            .ok()
            .flatten()
            .map(|row| (row, true))
            .or_else(|| {
                store
                    .get_including_deleted(row_id)
                    .ok()
                    .flatten()
                    .map(|row| (row, false))
            })
        else {
            continue;
        };
        output.push(row);
    }
    output
}

// HE1069-03: primary read propagates; fallback read silently returns None.
pub fn he1069_03_import(store: &Store, id: i32, eid: Option<&str>) -> io::Result<Option<String>> {
    let candidate: Option<String> = {
        store.get_including_deleted(id)?.or_else(|| {
            if let Some(eid) = eid {
                store.find("source", eid).ok().flatten()
            } else {
                None
            }
        })
    };
    Ok(candidate)
}

// HE1069-04: failed connection/query becomes an empty prefix index.
pub fn he1069_04_store_display_ids(store: &Store) -> HashMap<String, String> {
    store
        .lock_conn()
        .ok()
        .and_then(|conn| prefix_map(&conn).ok())
        .unwrap_or_default()
}

// HE1069-05: a query_row failure takes the same fallback as absent scope.
pub fn he1069_05_scoped_alias(
    tx: &rusqlite::Transaction<'_>,
    scope: Option<&str>,
) -> Option<String> {
    let row: Option<String> = if let Some(scope) = scope {
        tx.query_row(
            "SELECT value FROM aliases WHERE scope = ?1",
            [scope],
            |row| Ok(row.get::<_, String>(0)?),
        )
        .ok()
    } else {
        None
    };
    let row = match row {
        Some(r) => Some(r),
        None => Some("cross-source fallback".into()),
    };
    row
}

// HE1069-06: each Result .ok()? returns absence on a database failure.
pub fn he1069_06_resolve_status_alias_in_tx(
    tx: &rusqlite::Transaction<'_>,
    name: &str,
) -> Option<String> {
    let mut stmt = tx.prepare("SELECT old_name, new_name FROM aliases").ok()?;
    let aliases = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    aliases
        .into_iter()
        .find(|(old, _)| old == name)
        .map(|(_, new)| new)
}

// HE1069-07: std parser substitutes for serde_json; identical let-else shape.
pub fn he1069_07_supersession_index(payloads: &[&str]) -> Vec<u32> {
    let mut provenance = Vec::new();
    for payload in payloads {
        let Ok(payload) = payload.parse::<u32>() else {
            continue;
        };
        provenance.push(payload);
    }
    provenance
}

pub struct Adapter;
impl Adapter {
    fn fetch_detail(&self, _id: &str) -> io::Result<String> {
        Err(io::Error::other("network fault"))
    }
}
// HE1069-08: retain the original body when hydration fails.
pub fn he1069_08_hydrate(adapter: &Adapter, body: &mut String, external_id: Option<&str>) {
    if let Some(id) = external_id {
        if let Ok(detail_body) = adapter.fetch_detail(id) {
            *body = detail_body;
        }
    }
}

fn map_row(row: &str) -> Result<u32, std::num::ParseIntError> {
    row.parse()
}
// HE1069-09: eprintln substitutes for tracing::warn; failure is observable.
pub fn he1069_09_map_rows(rows: &[&str]) -> Result<Vec<u32>, String> {
    let mut tasks = Vec::new();
    for row in rows {
        match map_row(row) {
            Ok(task) => tasks.push(task),
            Err(e) => {
                eprintln!("skipping row: {}", e);
            }
        }
    }
    Ok(tasks)
}

pub mod dilution;
