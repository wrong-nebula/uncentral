//! Zero-copy UnixFS DAG builder and compact binary block-offset index (`.uipfs`).
//!
//! Computes deterministic CIDv1 UnixFS Merkle DAGs directly over read-only local model files
//! without duplicating weight data. Stores internal DAG-PB nodes + sorted `(sha256 -> file_idx,
//! offset, len)` leaf entries in a compact binary file with zero host paths at rest.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::IpfsError;
use crate::cid::{CODEC_DAG_PB, CODEC_RAW, Cid};
use crate::unixfs::{DEFAULT_LINKS_PER_BLOCK, PbLink, PbNode, UnixFsData};

const INDEX_MAGIC: &[u8; 8] = b"UIPFS01\0";
const MAX_INDEX_FILES: usize = 1_000_000;
const MAX_INDEX_RELPATH_BYTES: usize = 4096;
const MAX_INDEX_DAG_NODES: usize = 2_000_000;
const MAX_INDEX_DAG_NODE_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEX_LEAVES: usize = 50_000_000;

/// Compact zero-copy mapping from a raw leaf block's SHA-256 digest to a byte range in a local file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafLocation {
    pub digest: [u8; 32],
    pub file_idx: u32,
    pub offset: u64,
    pub length: u32,
}

/// Metadata for each file indexed inside a UnixFS model directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedFileEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub cid: Cid,
}

/// Complete zero-copy UnixFS index for a local model or dataset directory.
#[derive(Debug, Clone)]
pub struct UnixFsIndex {
    pub root_cid: Cid,
    pub chunk_size: u32,
    pub total_bytes: u64,
    pub files: Vec<IndexedFileEntry>,
    /// Serialized `dag-pb` internal nodes keyed by their 32-byte SHA-256 digest.
    pub dag_nodes: BTreeMap<[u8; 32], Vec<u8>>,
    /// Sorted by `digest` for O(log N) lookup of any raw leaf block.
    pub leaves: Vec<LeafLocation>,
}

impl UnixFsIndex {
    /// Total number of unique content-addressed blocks (DAG-PB + raw leaves).
    pub fn block_count(&self) -> u64 {
        (self.dag_nodes.len() + self.leaves.len()) as u64
    }

    /// Looks up raw block bytes by [`Cid`], reading leaf chunks directly from read-only `file_paths`.
    pub fn read_block(
        &self,
        cid: &Cid,
        file_paths: &[(String, PathBuf)],
    ) -> Result<Option<Vec<u8>>, IpfsError> {
        match cid.codec {
            CODEC_DAG_PB => Ok(self.dag_nodes.get(&cid.digest).cloned()),
            CODEC_RAW => {
                let Ok(idx) = self
                    .leaves
                    .binary_search_by_key(&cid.digest, |entry| entry.digest)
                else {
                    return Ok(None);
                };
                let loc = self.leaves[idx];
                let Some((_, disk_path)) = file_paths.get(loc.file_idx as usize) else {
                    return Err(IpfsError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("indexed file index {} missing", loc.file_idx),
                    )));
                };
                let mut f = File::open(disk_path)?;
                f.seek(SeekFrom::Start(loc.offset))?;
                let mut buf = vec![0u8; loc.length as usize];
                f.read_exact(&mut buf)?;
                // Paranoid zero-trust guard: verify file has not mutated under us.
                if !cid.verify_bytes(&buf) {
                    return Err(IpfsError::DigestMismatch {
                        expected: cid.to_string(),
                        actual: Cid::new_raw(&buf).to_string(),
                    });
                }
                Ok(Some(buf))
            }
            _ => Ok(None),
        }
    }

    /// Checks whether this index contains `cid` without touching disk.
    pub fn has_block(&self, cid: &Cid) -> bool {
        match cid.codec {
            CODEC_DAG_PB => self.dag_nodes.contains_key(&cid.digest),
            CODEC_RAW => self
                .leaves
                .binary_search_by_key(&cid.digest, |entry| entry.digest)
                .is_ok(),
            _ => false,
        }
    }

    /// Resolves a relative file path (e.g. `config.json`) to its indexed file slot & size.
    pub fn find_file_index(&self, rel_path: &str) -> Option<(usize, &IndexedFileEntry)> {
        let normalized = rel_path.trim_start_matches('/');
        self.files
            .iter()
            .enumerate()
            .find(|(_, f)| f.relative_path == normalized)
    }

    /// Saves this compact zero-copy index to `path` with `0600` permissions on Unix.
    pub fn save_to_file(&self, path: &Path) -> Result<(), IpfsError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("uipfs.tmp");
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp)?;
        let mut w = BufWriter::new(file);

        w.write_all(INDEX_MAGIC)?;
        w.write_all(&self.root_cid.codec.to_le_bytes())?;
        w.write_all(&self.root_cid.digest)?;
        w.write_all(&self.chunk_size.to_le_bytes())?;
        w.write_all(&self.total_bytes.to_le_bytes())?;

        // File metadata table (relative paths only — zero host paths)
        w.write_all(&(self.files.len() as u32).to_le_bytes())?;
        for f in &self.files {
            let rel_bytes = f.relative_path.as_bytes();
            w.write_all(&(rel_bytes.len() as u32).to_le_bytes())?;
            w.write_all(rel_bytes)?;
            w.write_all(&f.size_bytes.to_le_bytes())?;
            w.write_all(&f.cid.codec.to_le_bytes())?;
            w.write_all(&f.cid.digest)?;
        }

        // DAG-PB internal nodes
        w.write_all(&(self.dag_nodes.len() as u32).to_le_bytes())?;
        for (digest, payload) in &self.dag_nodes {
            w.write_all(digest)?;
            w.write_all(&(payload.len() as u32).to_le_bytes())?;
            w.write_all(payload)?;
        }

        // Sorted leaf locations (48 bytes per entry)
        w.write_all(&(self.leaves.len() as u64).to_le_bytes())?;
        for leaf in &self.leaves {
            w.write_all(&leaf.digest)?;
            w.write_all(&leaf.file_idx.to_le_bytes())?;
            w.write_all(&leaf.offset.to_le_bytes())?;
            w.write_all(&leaf.length.to_le_bytes())?;
        }
        w.flush()?;
        drop(w);
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Loads a compact zero-copy `.uipfs` index file from disk.
    pub fn load_from_file(path: &Path) -> Result<Self, IpfsError> {
        let mut r = BufReader::new(File::open(path)?);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != INDEX_MAGIC {
            return Err(IpfsError::InvalidDag(String::from(
                "invalid .uipfs index magic",
            )));
        }
        let root_codec = read_u64_le(&mut r)?;
        let root_digest = read_32(&mut r)?;
        let root_cid = Cid::from_digest(root_codec, root_digest);
        let chunk_size = read_u32_le(&mut r)?;
        if chunk_size == 0 || chunk_size > 4 * 1024 * 1024 {
            return Err(IpfsError::InvalidDag(format!(
                "invalid .uipfs chunk_size {chunk_size}"
            )));
        }
        let total_bytes = read_u64_le(&mut r)?;

        let file_count = read_u32_le(&mut r)? as usize;
        if file_count > MAX_INDEX_FILES {
            return Err(IpfsError::InvalidDag(format!(
                ".uipfs file_count {file_count} exceeds safety cap"
            )));
        }
        let mut files = Vec::with_capacity(file_count.min(1024));
        for _ in 0..file_count {
            let rel_len = read_u32_le(&mut r)? as usize;
            if rel_len == 0 || rel_len > MAX_INDEX_RELPATH_BYTES {
                return Err(IpfsError::InvalidDag(format!(
                    ".uipfs relative_path length {rel_len} out of bounds"
                )));
            }
            let mut rel_buf = vec![0u8; rel_len];
            r.read_exact(&mut rel_buf)?;
            let relative_path = String::from_utf8(rel_buf)
                .map_err(|e| IpfsError::InvalidDag(format!("invalid UTF-8 relpath: {e}")))?;
            if relative_path.starts_with('/')
                || relative_path.contains('\\')
                || relative_path.contains('\0')
                || relative_path
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err(IpfsError::InvalidDag(format!(
                    "unsafe relative path in .uipfs index: '{relative_path}'"
                )));
            }
            let size_bytes = read_u64_le(&mut r)?;
            let codec = read_u64_le(&mut r)?;
            let digest = read_32(&mut r)?;
            files.push(IndexedFileEntry {
                relative_path,
                size_bytes,
                cid: Cid::from_digest(codec, digest),
            });
        }

        let dag_count = read_u32_le(&mut r)? as usize;
        if dag_count > MAX_INDEX_DAG_NODES {
            return Err(IpfsError::InvalidDag(format!(
                ".uipfs dag_count {dag_count} exceeds safety cap"
            )));
        }
        let mut dag_nodes = BTreeMap::new();
        for _ in 0..dag_count {
            let digest = read_32(&mut r)?;
            let len = read_u32_le(&mut r)? as usize;
            if len > MAX_INDEX_DAG_NODE_BYTES {
                return Err(IpfsError::InvalidDag(format!(
                    ".uipfs dag node length {len} exceeds safety cap"
                )));
            }
            let mut payload = vec![0u8; len];
            r.read_exact(&mut payload)?;
            dag_nodes.insert(digest, payload);
        }

        let leaf_count_u64 = read_u64_le(&mut r)?;
        let leaf_count = usize::try_from(leaf_count_u64).unwrap_or(usize::MAX);
        if leaf_count > MAX_INDEX_LEAVES {
            return Err(IpfsError::InvalidDag(format!(
                ".uipfs leaf_count {leaf_count_u64} exceeds safety cap"
            )));
        }
        let mut leaves = Vec::with_capacity(leaf_count.min(4096));
        for _ in 0..leaf_count {
            let digest = read_32(&mut r)?;
            let file_idx = read_u32_le(&mut r)?;
            let offset = read_u64_le(&mut r)?;
            let length = read_u32_le(&mut r)?;
            leaves.push(LeafLocation {
                digest,
                file_idx,
                offset,
                length,
            });
        }

        Ok(Self {
            root_cid,
            chunk_size,
            total_bytes,
            files,
            dag_nodes,
            leaves,
        })
    }
}

/// Builds a canonical UnixFS v1 / CIDv1 zero-copy index over `(relative_path, disk_path)` pairs.
///
/// Matches `ipfs add -r --cid-version=1 --raw-leaves --chunker=size-<chunk_size>` byte-for-byte.
pub fn build_unixfs_index(
    file_paths: &[(String, PathBuf)],
    chunk_size: usize,
) -> Result<UnixFsIndex, IpfsError> {
    if chunk_size == 0 || chunk_size > 4 * 1024 * 1024 {
        return Err(IpfsError::InvalidDag(format!(
            "unsupported UnixFS chunk size {chunk_size}"
        )));
    }

    let mut dag_nodes: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let mut leaves: Vec<LeafLocation> = Vec::new();
    let mut indexed_files: Vec<IndexedFileEntry> = Vec::with_capacity(file_paths.len());
    let mut total_bytes = 0u64;
    let mut dir_tree = DirBuilder::default();

    let mut chunk_buf = vec![0u8; chunk_size];

    for (file_idx, (rel_path, disk_path)) in file_paths.iter().enumerate() {
        let clean_rel = rel_path.trim_start_matches('/').replace('\\', "/");
        if clean_rel.is_empty()
            || clean_rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(IpfsError::InvalidDag(format!(
                "unsafe relative path in UnixFS index: '{rel_path}'"
            )));
        }

        let mut f = File::open(disk_path)?;
        let file_len = f.metadata()?.len();
        total_bytes = total_bytes.saturating_add(file_len);

        let (file_cid, file_tsize) = if file_len == 0 {
            let cid = Cid::new_raw(&[]);
            leaves.push(LeafLocation {
                digest: cid.digest,
                file_idx: file_idx as u32,
                offset: 0,
                length: 0,
            });
            (cid, 0u64)
        } else {
            let mut offset = 0u64;
            let mut chunk_entries: Vec<(Cid, u64, u64)> = Vec::new(); // (cid, data_size, dag_tsize)
            loop {
                let n = read_full_chunk(&mut f, &mut chunk_buf)?;
                if n == 0 {
                    break;
                }
                let digest: [u8; 32] = Sha256::digest(&chunk_buf[..n]).into();
                let cid = Cid::from_digest(CODEC_RAW, digest);
                leaves.push(LeafLocation {
                    digest,
                    file_idx: file_idx as u32,
                    offset,
                    length: n as u32,
                });
                chunk_entries.push((cid, n as u64, n as u64));
                offset += n as u64;
            }
            build_balanced_file_dag(&chunk_entries, &mut dag_nodes)
        };

        indexed_files.push(IndexedFileEntry {
            relative_path: clean_rel.clone(),
            size_bytes: file_len,
            cid: file_cid,
        });
        dir_tree.insert_file(&clean_rel, file_cid, file_tsize);
    }

    let (root_cid, _) = dir_tree.finalize(&mut dag_nodes);

    // Sort & deduplicate identical leaf blocks for fast O(log N) lookup
    leaves.sort_by_key(|l| l.digest);
    leaves.dedup_by_key(|l| l.digest);

    Ok(UnixFsIndex {
        root_cid,
        chunk_size: chunk_size as u32,
        total_bytes,
        files: indexed_files,
        dag_nodes,
        leaves,
    })
}

fn read_full_chunk(f: &mut File, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = f.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Builds a Kubo-compatible balanced UnixFS File DAG with `DEFAULT_LINKS_PER_BLOCK` (174) fan-out.
fn build_balanced_file_dag(
    leaves: &[(Cid, u64, u64)],
    dag_nodes: &mut BTreeMap<[u8; 32], Vec<u8>>,
) -> (Cid, u64) {
    if leaves.len() == 1 {
        return (leaves[0].0, leaves[0].2);
    }

    let mut level: Vec<(Cid, u64, u64)> = leaves.to_vec();
    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(DEFAULT_LINKS_PER_BLOCK));
        for group in level.chunks(DEFAULT_LINKS_PER_BLOCK) {
            let mut links = Vec::with_capacity(group.len());
            let mut blocksizes = Vec::with_capacity(group.len());
            let mut data_sum = 0u64;
            let mut tsize_sum = 0u64;
            for &(cid, data_sz, child_tsize) in group {
                links.push(PbLink {
                    hash: cid,
                    name: Some(String::new()),
                    tsize: Some(child_tsize),
                });
                blocksizes.push(data_sz);
                data_sum = data_sum.saturating_add(data_sz);
                tsize_sum = tsize_sum.saturating_add(child_tsize);
            }
            let ufs = UnixFsData::file(data_sum, blocksizes).encode();
            let pb = PbNode {
                links,
                data: Some(ufs),
            };
            let encoded = pb.encode_canonical();
            let node_cid = Cid::new_dag_pb(&encoded);
            let node_tsize = tsize_sum.saturating_add(encoded.len() as u64);
            dag_nodes.insert(node_cid.digest, encoded);
            next_level.push((node_cid, data_sum, node_tsize));
        }
        level = next_level;
    }
    (level[0].0, level[0].2)
}

#[derive(Default)]
struct DirBuilder {
    files: BTreeMap<String, (Cid, u64)>,
    subdirs: BTreeMap<String, DirBuilder>,
}

impl DirBuilder {
    fn insert_file(&mut self, rel_path: &str, cid: Cid, tsize: u64) {
        if let Some((head, rest)) = rel_path.split_once('/') {
            self.subdirs
                .entry(head.to_owned())
                .or_default()
                .insert_file(rest, cid, tsize);
        } else {
            self.files.insert(rel_path.to_owned(), (cid, tsize));
        }
    }

    fn finalize(&self, dag_nodes: &mut BTreeMap<[u8; 32], Vec<u8>>) -> (Cid, u64) {
        let mut links = Vec::with_capacity(self.files.len() + self.subdirs.len());
        let mut tsize_sum = 0u64;
        for (name, &(cid, tsize)) in &self.files {
            links.push(PbLink {
                hash: cid,
                name: Some(name.clone()),
                tsize: Some(tsize),
            });
            tsize_sum = tsize_sum.saturating_add(tsize);
        }
        for (name, sub) in &self.subdirs {
            let (sub_cid, sub_tsize) = sub.finalize(dag_nodes);
            links.push(PbLink {
                hash: sub_cid,
                name: Some(name.clone()),
                tsize: Some(sub_tsize),
            });
            tsize_sum = tsize_sum.saturating_add(sub_tsize);
        }
        let pb = PbNode {
            links,
            data: Some(UnixFsData::directory().encode()),
        };
        let encoded = pb.encode_canonical();
        let cid = Cid::new_dag_pb(&encoded);
        let total_tsize = tsize_sum.saturating_add(encoded.len() as u64);
        dag_nodes.insert(cid.digest, encoded);
        (cid, total_tsize)
    }
}

fn read_u32_le<R: Read>(r: &mut R) -> Result<u32, IpfsError> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> Result<u64, IpfsError> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_32<R: Read>(r: &mut R) -> Result<[u8; 32], IpfsError> {
    let mut b = [0u8; 32];
    r.read_exact(&mut b)?;
    Ok(b)
}

/// Computes a deterministic content fingerprint for an indexed model's file list so unchanged
/// models reuse their cached `.uipfs` index without re-reading disk.
pub fn compute_ipfs_content_fingerprint(files: &[(String, u64, i64)], chunk_size: usize) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"uncentral:ipfs-unixfs-v1:");
    h.update(&(chunk_size as u64).to_le_bytes());
    for (rel, sz, mtime_ns) in files {
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(&sz.to_le_bytes());
        h.update(&mtime_ns.to_le_bytes());
    }
    h.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_saves_loads_and_reads_zero_copy_unixfs_index() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("config.json");
        let f2 = dir.path().join("weights.bin");
        fs::write(&f1, b"{\"arch\":\"qwen2\"}").unwrap();
        let big = vec![0xABu8; 600_000]; // spans 3 chunks at 256 KiB
        fs::write(&f2, &big).unwrap();

        let paths = vec![
            (String::from("config.json"), f1.clone()),
            (String::from("sub/weights.bin"), f2.clone()),
        ];
        let idx = build_unixfs_index(&paths, 262_144).unwrap();
        assert_eq!(idx.files.len(), 2);
        assert_eq!(idx.total_bytes, 16 + 600_000);
        // Save and reload .uipfs
        let idx_file = dir.path().join("model.uipfs");
        idx.save_to_file(&idx_file).unwrap();
        let loaded = UnixFsIndex::load_from_file(&idx_file).unwrap();
        assert_eq!(loaded.root_cid, idx.root_cid);
        assert_eq!(loaded.leaves.len(), idx.leaves.len());

        // Verify zero-copy read of root DAG-PB & single-chunk file leaf
        let root_bytes = loaded
            .read_block(&loaded.root_cid, &paths)
            .unwrap()
            .unwrap();
        assert!(loaded.root_cid.verify_bytes(&root_bytes));

        let cfg_cid = loaded.files[0].cid;
        let cfg_bytes = loaded.read_block(&cfg_cid, &paths).unwrap().unwrap();
        assert_eq!(cfg_bytes, b"{\"arch\":\"qwen2\"}");
    }
}
