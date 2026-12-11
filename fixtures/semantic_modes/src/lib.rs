use std::collections::BTreeMap;

// Deliberately mixes configured vocabularies and imports across a boundary.
pub fn render_query(changeset: &std::path::Path) -> usize {
    let pane = changeset.to_str().unwrap();
    let overlay = BTreeMap::<String, usize>::new();
    let sqlite = pane.len();
    let transaction = overlay.len();
    sqlite + transaction
}
