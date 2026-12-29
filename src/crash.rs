//! Game crashes: the PS5 writes DIR/<TID>_<n>/prosperocore-<n>-0x<pid>-<process>.prosperodmp and
//! deletes it seconds later; launch.rs on_exit matches it by pid. The last crash per title is kept in
//! FILE (DESIGN.md "Crash report").
use std::collections::HashMap;
use std::path::Path;

pub const DIR: &str = "/user/devlog/system/sce_coredumps.0";
/// Not in the game's cache: for a pkg the cache is /app0, so the game would see it.
pub const FILE: &str = "/data/krakenmount/crashes.json";

#[derive(Clone, Debug, PartialEq)]
pub struct Crash {
    /// Unix seconds.
    pub at: u64,
    /// "eboot.bin"
    pub process: String,
    /// The console's crash folder name ("PPSA22327_1795166239").
    pub folder: String,
    /// The exit status from NOTE_EXIT ("killed by signal 11").
    pub status: String,
}

/// "PPSA22327_1795166239" -> "PPSA22327".
pub fn folder_tid(name: &str) -> Option<&str> {
    let (tid, n) = name.split_once('_')?;
    let digits = !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    (digits && crate::scan::valid_tid(tid)).then_some(tid)
}

/// "prosperocore-1795166239-0x000000e9-eboot.bin.prosperodmp" -> (0xe9, "eboot.bin").
pub fn dump_pid_process(file: &str) -> Option<(libc::pid_t, &str)> {
    let rest = file.strip_prefix("prosperocore-")?.strip_suffix(".prosperodmp")?;
    let mut parts = rest.splitn(3, '-');
    let (_, pid, process) = (parts.next()?, parts.next()?, parts.next()?);
    let pid = libc::pid_t::from_str_radix(pid.strip_prefix("0x")?, 16).ok()?;
    (!process.is_empty()).then_some((pid, process))
}

/// The NOTE_EXIT data, a wait(2) status: "exited with 0", "killed by signal 11".
pub fn exit_status(status: i32) -> String {
    match status & 0x7f {
        0 => format!("exited with {}", (status >> 8) & 0xff),
        0x7f => format!("status {status:#x}"),
        sig => format!("killed by signal {sig}"),
    }
}

/// The dump of `pid` among the `<tid>_*` folders in `dir`: (folder, process).
pub fn find_in(dir: &Path, tid: &str, pid: libc::pid_t) -> Option<(String, String)> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let folder = e.file_name().to_string_lossy().into_owned();
        if folder_tid(&folder) != Some(tid) {
            continue;
        }
        let Ok(files) = std::fs::read_dir(e.path()) else { continue };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if let Some((p, process)) = dump_pid_process(&name) {
                if p == pid {
                    return Some((folder, process.to_string()));
                }
            }
        }
    }
    None
}

pub fn load_from(path: &Path) -> HashMap<String, Crash> {
    let Ok(text) = std::fs::read_to_string(path) else { return HashMap::new() };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&text) else { return HashMap::new() };
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or("").to_string();
    map.into_iter()
        .map(|(tid, v)| {
            let c = Crash { at: v["at"].as_u64().unwrap_or(0), process: s(&v, "process"), folder: s(&v, "folder"), status: s(&v, "status") };
            (tid, c)
        })
        .collect()
}

/// Temp file + rename: never a half file.
pub fn save_to(path: &Path, crashes: &HashMap<String, Crash>) -> std::io::Result<()> {
    let map: serde_json::Map<String, serde_json::Value> = crashes
        .iter()
        .map(|(tid, c)| {
            let v = serde_json::json!({"at": c.at, "process": c.process, "folder": c.folder, "status": c.status});
            (tid.clone(), v)
        })
        .collect();
    let tmp = path.with_extension("json.tmp");
    crate::sys::write_atomic(path, &tmp, serde_json::Value::Object(map).to_string().as_bytes(), None, false)
}

/// FILE's parse, kept while its (inode, size, mtime) holds: `/api/state` asks on every UI poll.
static MEMO: std::sync::Mutex<Option<((u64, u64, i64, i64), HashMap<String, Crash>)>> = std::sync::Mutex::new(None);

pub fn load() -> HashMap<String, Crash> {
    use std::os::unix::fs::MetadataExt;
    // ponytail: a rewrite with the same inode, size and mtime (ns) keeps the old parse; save_to renames, so a new inode.
    let Ok(m) = std::fs::metadata(FILE) else { return HashMap::new() };
    let key = (m.ino(), m.size(), m.mtime(), m.mtime_nsec());
    let mut memo = MEMO.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, map)) = memo.as_ref().filter(|(k, _)| *k == key) {
        return map.clone();
    }
    let map = load_from(Path::new(FILE));
    *memo = Some((key, map.clone()));
    map
}

fn check_in(dir: &Path, file: &Path, tid: &str, pid: libc::pid_t, status: &str, when: &str) -> bool {
    let Some((folder, process)) = find_in(dir, tid, pid) else { return false };
    log!("{tid}: crashed ({process}, {status}), dump found {when}; the console's crash dump: {}/{folder}", dir.display());
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = if file == Path::new(FILE) { load() } else { load_from(file) };
    all.insert(tid.to_string(), Crash { at, process, folder, status: status.to_string() });
    match save_to(file, &all) {
        Ok(()) => true,
        Err(e) => {
            log!("{tid}: could not save {}: {e}", file.display());
            false
        }
    }
}

/// Records the dump of `pid`, when there is one, as `tid`'s last crash. `when` is for the log.
/// Returns `true` only when a dump was found and persisted.
pub fn check(tid: &str, pid: libc::pid_t, status: &str, when: &str) -> bool {
    check_in(Path::new(DIR), Path::new(FILE), tid, pid, status, when)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kraken-crash-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn check_in_returns_false_when_save_fails_and_true_when_saved() {
        let dir = tmp_dir("save");
        let dumps = dir.join("dumps");
        let dump_dir = dumps.join("PPSA22327_1795166239");
        std::fs::create_dir_all(&dump_dir).unwrap();
        std::fs::write(dump_dir.join("prosperocore-1795166239-0x00000042-eboot.bin.prosperodmp"), b"").unwrap();

        // Missing parent directory makes save_to fail: must return false (do not pretend persisted).
        let missing_file = dir.join("no-such-dir/crashes.json");
        assert!(!check_in(&dumps, &missing_file, "PPSA22327", 0x42, "killed by signal 11", "at exit"));
        assert!(load_from(&missing_file).is_empty());

        // Once the destination directory exists, retry persists and returns true.
        std::fs::create_dir_all(missing_file.parent().unwrap()).unwrap();
        assert!(check_in(&dumps, &missing_file, "PPSA22327", 0x42, "killed by signal 11", "100 ms after exit"));
        let saved = load_from(&missing_file);
        let c = saved.get("PPSA22327").expect("crash persisted");
        assert_eq!(c.process, "eboot.bin");
        assert_eq!(c.folder, "PPSA22327_1795166239");
        assert_eq!(c.status, "killed by signal 11");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
