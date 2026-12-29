//! The output file: an accumulating record of everything ever found.
//!
//! A scan is usually one of many — a different slice of a wordlist, a wider
//! `--indices`, a retry after a rate limit — and one run's findings are not
//! reproducible from the next. So the file is merged into rather than replaced:
//! a re-run adds what is new and keeps what was already there.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use bip39::{Language, Mnemonic};

use crate::{hd, keys};

/// One secret in the file, with the comment lines that belong above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Lines beginning `#`, in file order. Scans write none; they exist so
    /// notes added by hand survive a merge.
    pub comments: Vec<String>,
    /// The secret itself, exactly as written. Empty for comments that trail at
    /// the end of a file with no secret under them.
    pub line: String,
}

impl Record {
    /// Whether this record is only trailing comments and names no secret.
    fn is_dangling(&self) -> bool {
        self.line.is_empty()
    }
}

/// What a merge did, for reporting.
pub struct Merged {
    pub records: Vec<Record>,
    /// Secrets that were not in the file before.
    pub added: usize,
    /// Secrets already on file that gained new derivation paths.
    pub updated: usize,
    /// Secrets already on file with nothing new to say about them.
    pub unchanged: usize,
    /// Duplicate copies the file already held, folded into the first and
    /// dropped.
    pub folded: usize,
}

impl Merged {
    /// How many secrets the file holds now, this run's and every earlier one's.
    pub fn secrets(&self) -> usize {
        self.records.iter().filter(|r| !r.is_dangling()).count()
    }
}

/// The identity two spellings of one secret share: `0xAB…`, `ab…` and the WIF
/// form are one key, and a phrase respaced, recased or accented differently is one wallet.
pub fn identity(line: &str) -> String {
    let trimmed = keys::clean(line);
    if let Some(hex) = keys::normalize(trimmed) {
        return hex;
    }
    let mut text = Cow::Borrowed(trimmed);
    Mnemonic::normalize_utf8_cow(&mut text);
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Every secret the file holds, by identity: the set an input is filtered
/// against, so a secret known to be active is never scanned twice.
///
/// Identities rather than lines, since the input's spelling of a secret is
/// rarely the file's.
pub fn identities(records: &[Record]) -> HashSet<String> {
    records
        .iter()
        .filter(|record| !record.is_dangling())
        .map(|record| identity(&record.line))
        .collect()
}

/// Read the file back into records. A missing file is an empty list; any other
/// read failure is an error, since overwriting a file that could not be read
/// would destroy exactly what this module exists to protect.
pub fn load(path: &Path) -> Result<Vec<Record>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!(
            "could not read the existing {} ({e}); refusing to overwrite it",
            path.display()
        )),
    }
}

/// Split text into records: a run of comments plus the secret they sit above.
pub fn parse(text: &str) -> Vec<Record> {
    let mut records = Vec::new();
    let mut comments = Vec::new();

    for line in text.lines() {
        let trimmed = keys::clean(line);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            comments.push(trimmed.to_string());
        } else {
            records.push(Record {
                comments: std::mem::take(&mut comments),
                line: trimmed.to_string(),
            });
        }
    }
    // Comments with no secret under them are someone's notes, so they are kept.
    if !comments.is_empty() {
        records.push(Record {
            comments,
            line: String::new(),
        });
    }
    records
}

pub fn render(records: &[Record]) -> String {
    let mut out = String::new();
    for record in records {
        for comment in &record.comments {
            out.push_str(comment);
            out.push('\n');
        }
        if !record.is_dangling() {
            out.push_str(&record.line);
            out.push('\n');
        }
    }
    out
}

/// The wordlists in the order phrases are filed: the Latin-script languages
/// first, then Japanese, Korean and Chinese.
const WORDLIST_ORDER: [Language; 10] = [
    Language::English,
    Language::Spanish,
    Language::French,
    Language::Italian,
    Language::Portuguese,
    Language::Czech,
    Language::Japanese,
    Language::Korean,
    Language::SimplifiedChinese,
    Language::TraditionalChinese,
];

/// Where a record sorts: keys ascending, then anything that is not a key, then
/// trailing comments.
///
/// Keys sort on their normalized hex, so `0xAB…` files next to `ab…`; every key
/// is the same 64 digits wide, so comparing that text is comparing the numbers.
///
/// Phrases group by wordlist first, in `WORDLIST_ORDER`, then by word count —
/// 12-word phrases together, then 15, and so on — before spelling. A line that
/// is no valid phrase in any list sorts after them all.
fn order(record: &Record) -> (u8, usize, usize, String) {
    if record.is_dangling() {
        return (2, 0, 0, String::new());
    }
    match keys::normalize(&record.line) {
        Some(hex) => (0, 0, 0, hex),
        None => {
            let phrase = identity(&record.line);
            let wordlist = hd::language_of(&phrase)
                .and_then(|found| WORDLIST_ORDER.iter().position(|&l| l == found))
                .unwrap_or(WORDLIST_ORDER.len());
            (1, wordlist, phrase.split_whitespace().count(), phrase)
        }
    }
}

/// Give a record every comment from another naming the same secret, and say
/// whether that added anything.
///
/// Notes are added, never replaced: the line on file is the one that stays.
fn absorb(known: &mut Record, comments: Vec<String>) -> bool {
    let before = known.comments.len();
    for comment in comments {
        if !known.comments.contains(&comment) {
            known.comments.push(comment);
        }
    }
    known.comments.len() > before
}

/// Collapse records naming the same secret into the first of them, and index
/// what remains by identity.
///
/// Merging alone cannot do this: it compares *incoming* records against the
/// file, so two copies that arrive together — one file's findings pasted onto
/// another's — are both already existing and never meet. Folding the file onto
/// itself first hands the later copy's notes to the first.
fn fold(records: Vec<Record>) -> (Vec<Record>, HashMap<String, usize>, usize) {
    let mut kept: Vec<Record> = Vec::with_capacity(records.len());
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut folded = 0;

    for record in records {
        // Trailing comments name no secret, so none of them is a duplicate.
        if record.is_dangling() {
            kept.push(record);
            continue;
        }
        match index.get(&identity(&record.line)) {
            Some(&position) => {
                absorb(&mut kept[position], record.comments);
                folded += 1;
            }
            None => {
                index.insert(identity(&record.line), kept.len());
                kept.push(record);
            }
        }
    }
    (kept, index, folded)
}

/// Fold new findings into what the file already holds.
///
/// A secret already present is never rewritten, only extended with comments the
/// earlier run had not recorded. The result is sorted, so the file reads the
/// same however many runs built it and a diff shows only what was added.
///
/// Duplicates the file arrived with are folded away in the same pass, so a file
/// edited by hand comes back tidy on the next run.
pub fn merge(existing: Vec<Record>, incoming: Vec<Record>) -> Merged {
    let (mut records, mut index, folded) = fold(existing);

    let mut merged = Merged {
        added: 0,
        updated: 0,
        unchanged: 0,
        folded,
        records: Vec::new(),
    };

    for record in incoming {
        if record.is_dangling() {
            continue;
        }
        match index.get(&identity(&record.line)) {
            Some(&position) => match absorb(&mut records[position], record.comments) {
                true => merged.updated += 1,
                false => merged.unchanged += 1,
            },
            None => {
                index.insert(identity(&record.line), records.len());
                records.push(record);
                merged.added += 1;
            }
        }
    }

    // Sorted last: the index above addresses records by position. Cached,
    // since a phrase's key costs a parse per wordlist.
    records.sort_by_cached_key(order);
    merged.records = records;
    merged
}

/// Write a file of private keys readable only by its owner. `fs::write` would
/// create it 0644 under the usual umask, leaving spendable keys readable by
/// every account on the machine.
pub fn save(path: &Path, records: &[Record]) -> Result<(), String> {
    use std::io::Write;

    let mut file = create_private(path)?;
    file.write_all(render(records).as_bytes())
        .map_err(|e| format!("could not write {}: {e}", path.display()))
}

/// Create a file readable only by its owner, truncating any that is there.
///
/// The mode is set at creation so there is no window where the file exists
/// world-readable, and re-applied afterwards to tighten a file that already
/// existed — `mode` only applies to a file this call brings into being.
fn create_private(path: &Path) -> Result<fs::File, String> {
    let fail = |e: std::io::Error| format!("could not write {}: {e}", path.display());
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let file = options.open(path).map_err(fail)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(fail)?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon about";

    fn record(line: &str, comments: &[&str]) -> Record {
        Record {
            comments: comments.iter().map(|c| c.to_string()).collect(),
            line: line.to_string(),
        }
    }

    #[test]
    fn a_rerun_of_the_same_scan_changes_nothing() {
        let found = vec![record(KEY, &[]), record(PHRASE, &["# m/84'/0'/0'/0/0"])];
        let first = merge(Vec::new(), found.clone());
        assert_eq!(first.added, 2);

        let again = merge(first.records.clone(), found);
        assert_eq!((again.added, again.updated, again.unchanged), (0, 0, 2));
        assert_eq!(render(&again.records), render(&first.records));
    }

    #[test]
    fn earlier_findings_survive_a_later_run() {
        let first = merge(Vec::new(), vec![record(KEY, &[])]);
        // A second run over a different input: the first run's key must survive.
        let second = merge(first.records, vec![record(PHRASE, &[])]);
        assert_eq!(second.added, 1);
        assert_eq!(render(&second.records), format!("{KEY}\n{PHRASE}\n"));
    }

    #[test]
    fn the_same_secret_spelled_differently_is_not_added_twice() {
        let first = merge(Vec::new(), vec![record(KEY, &[])]);
        let respelled = vec![
            record(&format!("0x{}", KEY.to_ascii_uppercase()), &[]),
            record(&PHRASE.to_uppercase().replace(' ', "  "), &[]),
        ];
        let second = merge(first.records, respelled);
        assert_eq!(second.added, 1, "only the phrase is new");

        let third = merge(second.records.clone(), vec![record(PHRASE, &[])]);
        assert_eq!(third.added, 0);
        // The file keeps the spelling it already had, rather than churning.
        assert!(render(&third.records).contains(&format!("{KEY}\n")));
    }

    #[test]
    fn notes_on_a_secret_already_on_file_are_added_to_never_replaced() {
        let first = merge(Vec::new(), vec![record(PHRASE, &["# found 2026-08-08"])]);
        let second = merge(
            first.records,
            vec![record(PHRASE, &["# found 2026-08-08", "# swept"])],
        );
        assert_eq!((second.added, second.updated), (0, 1));
        assert_eq!(
            render(&second.records),
            format!("# found 2026-08-08\n# swept\n{PHRASE}\n")
        );
    }

    #[test]
    fn two_files_pasted_together_come_back_deduped() {
        // What merging two machines' results by hand looks like: one file's
        // lines on the end of another's, the shared secrets spelled however
        // each file happened to spell them, and nothing new to scan.
        let pasted = parse(&format!(
            "{KEY}\n# from the laptop\n{PHRASE}\n0x{}\n{}\n",
            KEY.to_ascii_uppercase(),
            PHRASE.to_uppercase()
        ));
        assert_eq!(pasted.len(), 4);

        let merged = merge(pasted, Vec::new());
        assert_eq!((merged.folded, merged.added), (2, 0));
        assert_eq!(merged.secrets(), 2);
        // The first spelling of each stays, with the second copy's note.
        assert_eq!(
            render(&merged.records),
            format!("{KEY}\n# from the laptop\n{PHRASE}\n")
        );
    }

    #[test]
    fn a_hand_edit_is_folded_and_sorted_by_the_next_run() {
        let high = format!("{}e", "f".repeat(63));
        // Pasted on the end, out of order, and repeating what is already there.
        let existing = parse(&format!("{high}\n{PHRASE}\n{KEY}\n{high}\n"));
        let merged = merge(existing, vec![record(PHRASE, &["# m/84'/0'/0'/0/0"])]);

        assert_eq!((merged.folded, merged.added, merged.updated), (1, 0, 1));
        assert_eq!(
            render(&merged.records),
            format!("{KEY}\n{high}\n# m/84'/0'/0'/0/0\n{PHRASE}\n")
        );
    }

    #[test]
    fn a_file_written_by_hand_round_trips() {
        // Blank lines go, but a header comment and the order stay put.
        let text = format!("# my finds\n\n{KEY}\n\n# note\n{PHRASE}\n");
        let records = parse(&text);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].comments, ["# my finds"]);
        assert_eq!(
            render(&records),
            format!("# my finds\n{KEY}\n# note\n{PHRASE}\n")
        );
    }

    #[test]
    fn trailing_comments_are_not_swallowed() {
        let records = parse(&format!("{KEY}\n# a note at the end\n"));
        assert_eq!(records.len(), 2);
        assert!(records[1].is_dangling());
        // They survive a merge, still at the end, and count for nothing.
        let merged = merge(records, vec![record(PHRASE, &[])]);
        assert_eq!(merged.added, 1);
        // Still last, because a note at the end of a file belongs at the end.
        assert_eq!(
            render(&merged.records),
            format!("{KEY}\n{PHRASE}\n# a note at the end\n")
        );
    }

    #[test]
    fn the_file_comes_out_sorted_lowest_key_first() {
        let key = |last: &str| format!("{}{last}", "0".repeat(63));
        // Arrival order is backwards, and `0xA…` is written so an unnormalized
        // sort of the raw text would misplace it: `0` sorts before `f`.
        let decorated = format!("0x{}", key("A"));
        let merged = merge(
            Vec::new(),
            vec![
                record(&key("f"), &[]),
                record(PHRASE, &[]),
                record(&decorated, &[]),
                record(&key("1"), &[]),
            ],
        );
        assert_eq!(
            render(&merged.records),
            format!("{}\n{decorated}\n{}\n{PHRASE}\n", key("1"), key("f")),
            "keys ascend by value and keep their spelling; phrases follow"
        );
    }

    #[test]
    fn phrases_group_by_length_before_spelling() {
        // Arrival order is wrong on both counts: the 24-word phrase first, and
        // the spellings backwards within each length. All-zero entropy spells
        // `abandon …`, all-ones `zoo …`.
        let phrase = |byte: u8, bytes: usize| {
            Mnemonic::from_entropy(&vec![byte; bytes])
                .unwrap()
                .to_string()
        };
        let (short_a, short_z) = (phrase(0, 16), phrase(0xff, 16));
        let (long_a, long_z) = (phrase(0, 32), phrase(0xff, 32));
        let merged = merge(
            Vec::new(),
            vec![
                record(&long_a, &[]),
                record(&short_z, &[]),
                record(&long_z, &[]),
                record(&short_a, &[]),
            ],
        );
        assert_eq!(
            render(&merged.records),
            format!("{short_a}\n{short_z}\n{long_a}\n{long_z}\n"),
            "12-word phrases first, alphabetically, then the 24-word ones"
        );
    }

    #[test]
    fn phrases_group_by_wordlist_before_length() {
        let phrase = |language, bytes: usize| {
            Mnemonic::from_entropy_in(language, &vec![0x5a; bytes])
                .unwrap()
                .to_string()
        };
        let english = phrase(Language::English, 32);
        let french = phrase(Language::French, 16);
        let spanish = phrase(Language::Spanish, 16);
        let japanese = phrase(Language::Japanese, 16);
        let unknown = "not a phrase at all";
        let merged = merge(
            Vec::new(),
            vec![
                record(unknown, &[]),
                record(&spanish, &[]),
                record(&japanese, &[]),
                record(&french, &[]),
                record(PHRASE, &[]),
                record(&english, &[]),
                record(KEY, &[]),
            ],
        );
        assert_eq!(
            render(&merged.records),
            format!("{KEY}\n{PHRASE}\n{english}\n{spanish}\n{french}\n{japanese}\n{unknown}\n"),
            "keys, then English by length, then each other wordlist in order, then the rest"
        );
    }

    #[test]
    fn every_wordlist_has_a_place_in_the_order() {
        for language in Language::ALL {
            assert!(WORDLIST_ORDER.contains(language), "{language}");
        }
    }

    #[test]
    fn an_accented_phrase_is_one_secret_however_it_was_composed() {
        let decomposed = Mnemonic::from_entropy_in(Language::French, &[0x05; 16])
            .unwrap()
            .to_string();
        let composed = decomposed.replace("e\u{301}", "\u{e9}");
        assert_ne!(
            composed, decomposed,
            "the test phrase needs an accented word"
        );
        let first = merge(Vec::new(), vec![record(&decomposed, &[])]);
        let second = merge(first.records, vec![record(&composed, &[])]);
        assert_eq!((second.added, second.unchanged), (0, 1));
    }

    #[test]
    fn a_later_run_slots_its_keys_into_place() {
        let middle = format!("8{}", "0".repeat(63));
        let high = format!("{}e", "f".repeat(63));
        let first = merge(Vec::new(), vec![record(&middle, &[])]);
        // KEY is the lowest there is, so it lands above the record already on
        // file — appending would leave the file unsorted.
        let second = merge(first.records, vec![record(&high, &[]), record(KEY, &[])]);
        assert_eq!(second.added, 2);
        assert_eq!(
            render(&second.records),
            format!("{KEY}\n{middle}\n{high}\n")
        );
    }
}
