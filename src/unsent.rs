//! Keys found but not yet accepted by allkeys.directory.
//!
//! The ledger is written before a batch is uploaded, and the next run skips
//! anything the ledger holds. Without this file a failed upload would leave
//! its keys on record locally and never sent. They are queued here before each
//! upload, and the file goes once the server has accepted everything in it.

use std::fs;
use std::path::Path;

use crate::{keys, outfile};

/// The keys waiting in the file, as normalized hex.
pub fn pending(path: &Path) -> Result<Vec<String>, String> {
    Ok(outfile::load(path)?
        .iter()
        .filter_map(|record| keys::normalize(&record.line))
        .collect())
}

/// Add `incoming` to the file and return everything now waiting, earlier
/// leftovers included. Written before the upload starts, so a crash or a
/// rejection mid-send still leaves the keys queued.
pub fn queue(path: &Path, incoming: &[String]) -> Result<Vec<String>, String> {
    let records = incoming
        .iter()
        .map(|key| outfile::Record {
            comments: Vec::new(),
            line: key.clone(),
        })
        .collect();
    let merged = outfile::merge(outfile::load(path)?, records);
    if merged.secrets() > 0 {
        outfile::save(path, &merged.records)?;
    }
    Ok(merged
        .records
        .iter()
        .filter_map(|record| keys::normalize(&record.line))
        .collect())
}

/// Remove the file once the server has accepted everything in it.
pub fn clear(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not remove {} ({e})", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const B: &str = "0000000000000000000000000000000000000000000000000000000000000002";

    fn scratch(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "allkeys-keycheck-unsent-{name}-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn queued_keys_survive_until_cleared() {
        let path = scratch("survive");
        assert_eq!(queue(&path, &[A.to_string()]).unwrap(), vec![A]);
        assert_eq!(pending(&path).unwrap(), vec![A]);

        clear(&path).unwrap();
        assert!(pending(&path).unwrap().is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn leftovers_are_sent_with_the_next_batch_once() {
        let path = scratch("leftovers");
        queue(&path, &[A.to_string()]).unwrap();

        let mut waiting = queue(&path, &[B.to_string(), A.to_string()]).unwrap();
        waiting.sort();
        assert_eq!(waiting, vec![A, B]);
        clear(&path).unwrap();
    }

    #[test]
    fn nothing_to_queue_creates_no_file() {
        let path = scratch("empty");
        assert!(queue(&path, &[]).unwrap().is_empty());
        assert!(!path.exists());
        clear(&path).unwrap();
    }
}
