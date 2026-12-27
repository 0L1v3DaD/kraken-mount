//! The inner filesystem's tree, walked through the mount as the console does: superblock at the metadata base, inode table one block
//! after (390 inodes to a block), one dirent stream per directory from `uroot` (inode 4). Ported from `ps5-dump-forge-fpkg/src/tree.rs`.
//!
//! Everything here is untrusted: counts are capped before sizing, every directory is entered once (a second visit is a cycle),
//! and the walk stops at a fixed number of entries and path bytes.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::pkg::{corrupt, le32, le64, Decoder, Image, BLOCK};
use crate::{Error, PRead};

const INODE_LEN: usize = 0xA8;
const INODES_PER_BLOCK: u64 = 390;
const FIRST_DIR_INODE: u32 = 4;
const DIRENT_FILE: u32 = 2;
const DIRENT_DIR: u32 = 3;
const DIRENT_DOT: u32 = 4;
const DIRENT_DOTDOT: u32 = 5;
const MAX_INODES: u64 = 4_000_000;
pub(crate) const MAX_ENTRIES: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 256 << 20;
const MAX_DIR_BYTES: u64 = 64 << 20;
const SUPERBLOCK_MAGIC: u64 = 20_130_315;

/// One walked entry, before the table is sorted.
pub(crate) struct Walked {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    /// Logical (mount) offset of a file's data; 0 for a directory.
    pub logical: u64,
    /// A file read from the CNT container instead: its absolute `.pkg` offset.
    pub cnt_at: Option<u64>,
}

struct Inode {
    mode: u16,
    size: u64,
    logical: u64,
}

fn shown(prefix: &str) -> &str {
    if prefix.is_empty() { "uroot" } else { prefix }
}

/// Walk the inner tree: every file and directory, unsorted, paths without a leading slash.
pub(crate) fn walk<R: PRead>(io: &R, img: &Image) -> Result<Vec<Walked>, Error> {
    let meta_base = img.meta_base;
    let mount_size = img.mount_size();
    if meta_base.checked_add(BLOCK).map_or(true, |e| e > mount_size) {
        return Err(corrupt(format!(
            "the metadata base {meta_base:#x} is past the mount's {mount_size:#x}"
        )));
    }
    let dec = core::cell::RefCell::new(Decoder::new());
    let mut sb = [0u8; 0x40];
    img.read_mount(io, meta_base, &mut sb, &mut dec.borrow_mut())?;
    if le64(&sb, 0) != 2 || le64(&sb, 8) != SUPERBLOCK_MAGIC {
        return Err(corrupt("inner superblock version/magic mismatch"));
    }
    if u64::from(le32(&sb, 0x20)) != BLOCK {
        return Err(corrupt(format!("inner block size {:#x}", le32(&sb, 0x20))));
    }
    let inode_count = le64(&sb, 0x30);
    let table_at = meta_base + BLOCK;
    let table_len = inode_count.div_ceil(INODES_PER_BLOCK).max(1) * BLOCK;
    let table_fits = inode_count <= MAX_INODES
        && table_at.checked_add(table_len).map_or(false, |e| e <= mount_size);
    if inode_count <= u64::from(FIRST_DIR_INODE) || !table_fits {
        return Err(corrupt(format!("implausible inner inode count {inode_count}")));
    }
    // Keep one 64 KiB inode-table block cached with its own Decoder so directory stream reads
    // never evict the inode block's Kraken cache and stored tables read ~390 inodes per pread.
    let inode_cache: core::cell::RefCell<(Option<u64>, Vec<u8>, Decoder)> =
        core::cell::RefCell::new((None, Vec::new(), Decoder::new()));
    let inode = |ino: u32| -> Result<Inode, Error> {
        if u64::from(ino) >= inode_count {
            return Err(corrupt(format!("inode {ino} is past the table's {inode_count}")));
        }
        let i = u64::from(ino);
        let blk_off = table_at + (i / INODES_PER_BLOCK) * BLOCK;
        let in_blk = ((i % INODES_PER_BLOCK) as usize) * INODE_LEN;
        let mut state = inode_cache.borrow_mut();
        let (cached_off, buf, idec) = &mut *state;
        if *cached_off != Some(blk_off) {
            let need = (mount_size - blk_off).min(BLOCK) as usize;
            if buf.len() != need {
                buf.resize(need, 0);
            }
            img.read_mount(io, blk_off, buf, idec)?;
            *cached_off = Some(blk_off);
        }
        let raw = buf
            .get(in_blk..in_blk + INODE_LEN)
            .ok_or_else(|| corrupt(format!("inode {ino} truncated inside block {blk_off:#x}")))?;
        Ok(Inode {
            mode: u16::from_le_bytes([raw[0], raw[1]]),
            size: le64(raw, 8),
            logical: le64(raw, 0x60),
        })
    };

    let mut out: Vec<Walked> = Vec::new();
    let mut path_bytes = 0usize;
    // Directory streams live in the metadata region, so together they cannot be longer than it.
    let mut dir_budget = mount_size - meta_base;
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let mut pending: Vec<(u32, String)> = vec![(FIRST_DIR_INODE, String::new())];
    while let Some((dir_ino, prefix)) = pending.pop() {
        if !visited.insert(dir_ino) {
            return Err(corrupt(format!("directory inode {dir_ino} is linked twice (a cycle)")));
        }
        let dir = inode(dir_ino)?;
        if dir.mode & 0xF000 != 0x4000 {
            return Err(corrupt(format!("inode {dir_ino} ({}) is not a directory", shown(&prefix))));
        }
        if dir.size > MAX_DIR_BYTES || dir.logical.checked_add(dir.size).map_or(true, |e| e > mount_size) {
            return Err(corrupt(format!(
                "directory {} claims {} bytes at {:#x}",
                shown(&prefix),
                dir.size,
                dir.logical
            )));
        }
        dir_budget = dir_budget
            .checked_sub(dir.size)
            .ok_or_else(|| corrupt("the directories claim more bytes than the metadata region holds"))?;
        let mut bytes = vec![0u8; dir.size as usize];
        img.read_mount(io, dir.logical, &mut bytes, &mut dec.borrow_mut())?;
        let mut o = 0usize;
        while o + 16 <= bytes.len() {
            let ino = le32(&bytes, o);
            let kind = le32(&bytes, o + 4);
            let name_len = le32(&bytes, o + 8) as usize;
            let ent_size = le32(&bytes, o + 12) as usize;
            if ent_size == 0 {
                break; // the zero padding after the last entry
            }
            if ent_size < 16 + name_len || o + 16 + name_len > bytes.len() {
                return Err(corrupt(format!("a directory entry of {} is malformed", shown(&prefix))));
            }
            let raw_name = &bytes[o + 16..o + 16 + name_len];
            o = o.saturating_add(ent_size);
            if kind == DIRENT_DOT || kind == DIRENT_DOTDOT {
                continue;
            }
            let name = core::str::from_utf8(raw_name)
                .ok()
                .filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.contains(['/', '\0']))
                .ok_or_else(|| {
                    corrupt(format!(
                        "{} holds a name that is not a valid path component ({:?})",
                        shown(&prefix),
                        String::from_utf8_lossy(raw_name)
                    ))
                })?;
            path_bytes = path_bytes.saturating_add(prefix.len() + 1 + name.len());
            if out.len() >= MAX_ENTRIES || path_bytes > MAX_PATH_BYTES {
                return Err(corrupt(format!(
                    "the image lists more than {MAX_ENTRIES} entries or {MAX_PATH_BYTES} path bytes"
                )));
            }
            let path = if prefix.is_empty() { String::from(name) } else { format!("{prefix}/{name}") };
            if kind == DIRENT_DIR {
                out.push(Walked { path: path.clone(), is_dir: true, size: 0, logical: 0, cnt_at: None });
                pending.push((ino, path));
            } else if kind == DIRENT_FILE {
                let f = inode(ino)?;
                if f.mode & 0xF000 != 0x8000 {
                    return Err(corrupt(format!("{path}: inode {ino} is not a regular file")));
                }
                if f.logical.checked_add(f.size).map_or(true, |e| e > meta_base) {
                    return Err(corrupt(format!(
                        "{path}: {} bytes at {:#x} run past the data region",
                        f.size, f.logical
                    )));
                }
                out.push(Walked { path, is_dir: false, size: f.size, logical: f.logical, cnt_at: None });
            } else {
                return Err(corrupt(format!("{path}: unknown directory entry kind {kind}")));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::Desc;
    use crate::kraken::{KBlock, Kraken};
    use crate::outer::OuterFile;
    use crate::pkg::{Container, Image};
    use core::cell::Cell;

    struct CountingMem {
        data: Vec<u8>,
        reads: Cell<usize>,
    }

    impl PRead for CountingMem {
        fn pread(&self, off: u64, buf: &mut [u8]) -> Result<usize, Error> {
            self.reads.set(self.reads.get() + 1);
            let o = off as usize;
            if o >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - o);
            buf[..n].copy_from_slice(&self.data[o..o + n]);
            Ok(n)
        }
    }

    fn write_inode(buf: &mut [u8], table_at: usize, ino: u32, mode: u16, size: u64, logical: u64) {
        let i = u64::from(ino);
        let at = table_at + ((i / INODES_PER_BLOCK) * BLOCK + (i % INODES_PER_BLOCK) * INODE_LEN as u64) as usize;
        buf[at..at + 2].copy_from_slice(&mode.to_le_bytes());
        buf[at + 8..at + 16].copy_from_slice(&size.to_le_bytes());
        buf[at + 0x60..at + 0x68].copy_from_slice(&logical.to_le_bytes());
    }

    fn push_dirent(dir: &mut Vec<u8>, ino: u32, kind: u32, name: &str) {
        let nb = name.as_bytes();
        let ent_size = (16 + nb.len() + 7) & !7;
        let start = dir.len();
        dir.resize(start + ent_size, 0);
        dir[start..start + 4].copy_from_slice(&ino.to_le_bytes());
        dir[start + 4..start + 8].copy_from_slice(&kind.to_le_bytes());
        dir[start + 8..start + 12].copy_from_slice(&(nb.len() as u32).to_le_bytes());
        dir[start + 12..start + 16].copy_from_slice(&(ent_size as u32).to_le_bytes());
        dir[start + 16..start + 16 + nb.len()].copy_from_slice(nb);
    }

    #[test]
    fn walk_caches_inode_blocks_across_multiple_blocks_and_matches_exact_tree() {
        // Layout:
        //   0x00000..0x10000 (1 block): data region (meta_base = 0x10000)
        //   0x10000..0x20000 (block 1): superblock
        //   0x20000..0x40000 (blocks 2..4): 2 inode-table blocks (holding >390 inodes: 600 files + 3 dirs)
        //   0x40000..0x50000 (block 4): directory streams
        let meta_base = BLOCK;
        let table_at = (meta_base + BLOCK) as usize;
        let dirs_at = (meta_base + 3 * BLOCK) as usize;
        let mount_size = meta_base + 4 * BLOCK;
        let mut raw = vec![0u8; mount_size as usize];

        let file_count = 600u32;
        let inode_count = u64::from(FIRST_DIR_INODE + 3 + file_count);
        let sb = meta_base as usize;
        raw[sb..sb + 8].copy_from_slice(&2u64.to_le_bytes());
        raw[sb + 8..sb + 16].copy_from_slice(&SUPERBLOCK_MAGIC.to_le_bytes());
        raw[sb + 0x20..sb + 0x24].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        raw[sb + 0x30..sb + 0x38].copy_from_slice(&inode_count.to_le_bytes());

        // Root dir (ino 4) -> sub0 (ino 5, 300 files in block 0) + sub1 (ino 6, 300 files spanning block 0->1).
        let mut root_dir = Vec::new();
        push_dirent(&mut root_dir, FIRST_DIR_INODE, DIRENT_DOT, ".");
        push_dirent(&mut root_dir, FIRST_DIR_INODE + 1, DIRENT_DIR, "sub0");
        push_dirent(&mut root_dir, FIRST_DIR_INODE + 2, DIRENT_DIR, "sub1");

        let mut sub0_dir = Vec::new();
        let mut sub1_dir = Vec::new();
        for f in 0..file_count {
            let ino = FIRST_DIR_INODE + 3 + f;
            let sz = 100 + u64::from(f);
            let off = (u64::from(f) * 64) % (meta_base - 1024);
            write_inode(&mut raw, table_at, ino, 0x81ED, sz, off);
            let name = format!("f{f:04}.bin");
            if f < 300 {
                push_dirent(&mut sub0_dir, ino, DIRENT_FILE, &name);
            } else {
                push_dirent(&mut sub1_dir, ino, DIRENT_FILE, &name);
            }
        }

        let mut cursor = dirs_at;
        let put_dir = |buf: &mut [u8], cursor: &mut usize, bytes: &[u8]| -> u64 {
            let at = *cursor;
            buf[at..at + bytes.len()].copy_from_slice(bytes);
            *cursor += (bytes.len() + 63) & !63;
            at as u64
        };
        let root_off = put_dir(&mut raw, &mut cursor, &root_dir);
        let sub0_off = put_dir(&mut raw, &mut cursor, &sub0_dir);
        let sub1_off = put_dir(&mut raw, &mut cursor, &sub1_dir);

        write_inode(&mut raw, table_at, FIRST_DIR_INODE, 0x41ED, root_dir.len() as u64, root_off);
        write_inode(&mut raw, table_at, FIRST_DIR_INODE + 1, 0x41ED, sub0_dir.len() as u64, sub0_off);
        write_inode(&mut raw, table_at, FIRST_DIR_INODE + 2, 0x41ED, sub1_dir.len() as u64, sub1_off);

        let block_len = mount_size as u32;
        let kblock = KBlock {
            logical: 0,
            stored_at: 0,
            len: block_len,
            stored_len: block_len,
            desc: Desc { even_len: block_len.min(0x2_0000), mode: 0 },
        };
        let img = Image {
            pfs_offset: 0,
            meta_base,
            cnt: Container { content_id: String::new(), entries: Vec::new() },
            image: OuterFile::test_identity(mount_size),
            kraken: Kraken { blocks: vec![kblock], mount_size },
        };

        let io = CountingMem { data: raw, reads: Cell::new(0) };
        let entries = walk(&io, &img).expect("tree::walk must succeed");
        // 2 subdirs + 600 files = 602 walked entries.
        assert_eq!(entries.len(), 602);
        let files: Vec<&Walked> = entries.iter().filter(|e| !e.is_dir).collect();
        assert_eq!(files.len(), 600);
        // Spot-check entries in inode block 0 AND inode block 1 (ino >= 390).
        let first = files.iter().find(|e| e.path == "sub0/f0000.bin").unwrap();
        assert_eq!(first.size, 100);
        let cross = files.iter().find(|e| e.path == "sub1/f0599.bin").unwrap();
        assert_eq!(cross.size, 699);

        // Without inode-block caching this would do 1 (sb) + 3 (dirs) + 603 (inodes) = 607 preads.
        // With 64 KiB block caching: 1 (sb) + 3 (dirs) + 2..3 (inode blocks) <= 8 preads!
        let reads = io.reads.get();
        assert!(reads <= 8, "expected <= 8 preads with 64 KiB inode cache, got {reads}");
    }
}
