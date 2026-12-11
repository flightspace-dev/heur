//! `durability_drain_before_commit` true-positives + false-positive
//! controls. The module name **must** include a durability hint
//! (`audit`, `journal`, `log`, `cache`, `transaction`, `rollback`,
//! `compensation`, `wal`, `replay`, `checkpoint`, `outbox`) for the
//! detector's module-path gate to fire — that gate is what suppresses
//! the same shape from firing on unrelated code (see FP3 below).

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;

#[derive(Default)]
pub struct AuditBuffer {
    live: Vec<u8>,
    queue: VecDeque<u8>,
}

// TP1: drain(..) followed by a fallible write. Detector fires once on
// the drain site.
pub fn tp1_drain_then_write(buf: &mut AuditBuffer, mut out: File) -> std::io::Result<()> {
    let drained: Vec<u8> = buf.live.drain(..).collect();
    out.write_all(&drained)?;
    Ok(())
}

// TP2: pop_front + serde commit. Same shape, different commit verb.
pub fn tp2_popfront_then_serialize(buf: &mut AuditBuffer) -> std::io::Result<()> {
    if let Some(_byte) = buf.queue.pop_front() {
        let mut out = File::create("/tmp/audit-out")?;
        out.write_all(b"committed")?;
    }
    Ok(())
}

// FP1: drain followed by an infallible operation (no write/serialize).
// Detector should NOT fire — there's no commit risk.
pub fn fp1_drain_no_commit(buf: &mut AuditBuffer) {
    let _drained: Vec<u8> = buf.live.drain(..).collect();
}

// FP2: commit-only, no drain. Detector should NOT fire.
pub fn fp2_commit_only(out: &mut File) -> std::io::Result<()> {
    out.write_all(b"hello")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // FP3 (test context): same shape as TP1 inside #[cfg(test)] — must
    // be suppressed even though the module path matches.
    #[test]
    fn fp3_test_context_drain_then_write() {
        let mut buf = AuditBuffer::default();
        let _: Vec<u8> = buf.live.drain(..).collect();
        let _ = std::fs::File::create("/tmp/x").unwrap();
    }
}
