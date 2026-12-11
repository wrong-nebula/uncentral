//! Canonical IPLD DAG-PB and UnixFS v1 protobuf encoding/decoding (zero external `protoc`).

use crate::IpfsError;
use crate::cid::{Cid, read_uvarint, write_uvarint};

/// Standard Kubo balanced-DAG maximum children per internal file node.
pub const DEFAULT_LINKS_PER_BLOCK: usize = 174;

/// UnixFS v1 node type (`unixfs.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnixFsType {
    Raw = 0,
    Directory = 1,
    File = 2,
    Metadata = 3,
    Symlink = 4,
    HamtShard = 5,
}

impl UnixFsType {
    fn from_u64(v: u64) -> Result<Self, IpfsError> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Directory),
            2 => Ok(Self::File),
            3 => Ok(Self::Metadata),
            4 => Ok(Self::Symlink),
            5 => Ok(Self::HamtShard),
            other => Err(IpfsError::InvalidDag(format!(
                "unknown UnixFS node type {other}"
            ))),
        }
    }
}

/// Decoded UnixFS v1 payload embedded in `PBNode.Data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixFsData {
    pub kind: UnixFsType,
    pub data: Vec<u8>,
    pub filesize: Option<u64>,
    pub blocksizes: Vec<u64>,
}

impl UnixFsData {
    /// Encodes a UnixFS directory marker (`Type = Directory`).
    pub fn directory() -> Self {
        Self {
            kind: UnixFsType::Directory,
            data: Vec::new(),
            filesize: None,
            blocksizes: Vec::new(),
        }
    }

    /// Encodes a UnixFS file node metadata header.
    pub fn file(filesize: u64, blocksizes: Vec<u64>) -> Self {
        Self {
            kind: UnixFsType::File,
            data: Vec::new(),
            filesize: Some(filesize),
            blocksizes,
        }
    }

    /// Serializes to canonical proto2 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.data.len() + self.blocksizes.len() * 4);
        // field 1: Type (varint)
        out.push(0x08);
        write_uvarint(self.kind as u64, &mut out);
        // field 2: Data (bytes, optional)
        if !self.data.is_empty() {
            out.push(0x12);
            write_uvarint(self.data.len() as u64, &mut out);
            out.extend_from_slice(&self.data);
        }
        // field 3: filesize (varint, optional)
        if let Some(sz) = self.filesize {
            out.push(0x18);
            write_uvarint(sz, &mut out);
        }
        // field 4: blocksizes (unpacked repeated uint64)
        for &bs in &self.blocksizes {
            out.push(0x20);
            write_uvarint(bs, &mut out);
        }
        out
    }

    /// Decodes a `UnixFSData` protobuf payload.
    pub fn decode(buf: &[u8]) -> Result<Self, IpfsError> {
        let mut pos = 0usize;
        let mut kind = None;
        let mut data = Vec::new();
        let mut filesize = None;
        let mut blocksizes = Vec::new();

        while pos < buf.len() {
            let (tag, n) = read_uvarint(&buf[pos..])?;
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    kind = Some(UnixFsType::from_u64(v)?);
                }
                (2, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    let len = usize::try_from(len)
                        .map_err(|_| IpfsError::InvalidDag(String::from("data len overflow")))?;
                    if buf.len().saturating_sub(pos) < len {
                        return Err(IpfsError::InvalidDag(String::from("truncated UnixFS data")));
                    }
                    data.extend_from_slice(&buf[pos..pos + len]);
                    pos += len;
                }
                (3, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    filesize = Some(v);
                }
                (4, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    blocksizes.push(v);
                }
                (4, 2) => {
                    // Support packed repeated uint64 if produced by a third-party encoder
                    let (len, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    let len = usize::try_from(len)
                        .map_err(|_| IpfsError::InvalidDag(String::from("packed len overflow")))?;
                    if buf.len().saturating_sub(pos) < len {
                        return Err(IpfsError::InvalidDag(String::from(
                            "truncated packed blocksizes",
                        )));
                    }
                    let end = pos + len;
                    while pos < end {
                        let (v, n) = read_uvarint(&buf[pos..end])?;
                        pos += n;
                        blocksizes.push(v);
                    }
                }
                (_, wt) => {
                    pos = skip_unknown_field(buf, pos, wt)?;
                }
            }
        }

        let kind =
            kind.ok_or_else(|| IpfsError::InvalidDag(String::from("missing UnixFS Type")))?;
        Ok(Self {
            kind,
            data,
            filesize,
            blocksizes,
        })
    }
}

/// Single link inside a DAG-PB node (`PBLink`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbLink {
    pub hash: Cid,
    pub name: Option<String>,
    pub tsize: Option<u64>,
}

impl PbLink {
    fn encode(&self) -> Vec<u8> {
        let hash_bytes = self.hash.to_bytes();
        let mut out =
            Vec::with_capacity(hash_bytes.len() + self.name.as_deref().map_or(0, str::len) + 16);
        // field 1: Hash (bytes)
        out.push(0x0a);
        write_uvarint(hash_bytes.len() as u64, &mut out);
        out.extend_from_slice(&hash_bytes);
        // field 2: Name (string, optional)
        if let Some(ref name) = self.name {
            out.push(0x12);
            write_uvarint(name.len() as u64, &mut out);
            out.extend_from_slice(name.as_bytes());
        }
        // field 3: Tsize (varint, optional)
        if let Some(ts) = self.tsize {
            out.push(0x18);
            write_uvarint(ts, &mut out);
        }
        out
    }

    fn decode(buf: &[u8]) -> Result<Self, IpfsError> {
        let mut pos = 0usize;
        let mut hash = None;
        let mut name = None;
        let mut tsize = None;
        while pos < buf.len() {
            let (tag, n) = read_uvarint(&buf[pos..])?;
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    let len = usize::try_from(len)
                        .map_err(|_| IpfsError::InvalidDag(String::from("link hash overflow")))?;
                    if buf.len().saturating_sub(pos) < len {
                        return Err(IpfsError::InvalidDag(String::from("truncated link hash")));
                    }
                    hash = Some(Cid::from_bytes(&buf[pos..pos + len])?);
                    pos += len;
                }
                (2, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    let len = usize::try_from(len)
                        .map_err(|_| IpfsError::InvalidDag(String::from("link name overflow")))?;
                    if buf.len().saturating_sub(pos) < len {
                        return Err(IpfsError::InvalidDag(String::from("truncated link name")));
                    }
                    let s = std::str::from_utf8(&buf[pos..pos + len])
                        .map_err(|e| IpfsError::InvalidDag(format!("non-UTF8 link name: {e}")))?;
                    name = Some(s.to_owned());
                    pos += len;
                }
                (3, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    tsize = Some(v);
                }
                (_, wt) => {
                    pos = skip_unknown_field(buf, pos, wt)?;
                }
            }
        }
        let hash = hash.ok_or_else(|| IpfsError::InvalidDag(String::from("missing link hash")))?;
        Ok(Self { hash, name, tsize })
    }
}

/// IPLD DAG-PB node (`PBNode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbNode {
    pub links: Vec<PbLink>,
    pub data: Option<Vec<u8>>,
}

impl PbNode {
    /// Encodes to canonical IPLD DAG-PB wire format:
    /// `Links` (field 2) sorted by `Name` bytes, followed by `Data` (field 1).
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut sorted = self.links.clone();
        sorted.sort_by(|a, b| {
            a.name
                .as_deref()
                .unwrap_or("")
                .as_bytes()
                .cmp(b.name.as_deref().unwrap_or("").as_bytes())
        });
        let mut out = Vec::new();
        for link in &sorted {
            let encoded = link.encode();
            // field 2: Links (length-delimited)
            out.push(0x12);
            write_uvarint(encoded.len() as u64, &mut out);
            out.extend_from_slice(&encoded);
        }
        if let Some(ref data) = self.data {
            // field 1: Data (length-delimited)
            out.push(0x0a);
            write_uvarint(data.len() as u64, &mut out);
            out.extend_from_slice(data);
        }
        out
    }

    /// Decodes a DAG-PB node from raw wire bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, IpfsError> {
        let mut pos = 0usize;
        let mut links = Vec::new();
        let mut data = None;
        while pos < buf.len() {
            let (tag, n) = read_uvarint(&buf[pos..])?;
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    let len = usize::try_from(len)
                        .map_err(|_| IpfsError::InvalidDag(String::from("PBNode data overflow")))?;
                    if buf.len().saturating_sub(pos) < len {
                        return Err(IpfsError::InvalidDag(String::from("truncated PBNode data")));
                    }
                    data = Some(buf[pos..pos + len].to_vec());
                    pos += len;
                }
                (2, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..])?;
                    pos += n;
                    let len = usize::try_from(len)
                        .map_err(|_| IpfsError::InvalidDag(String::from("PBLink len overflow")))?;
                    if buf.len().saturating_sub(pos) < len {
                        return Err(IpfsError::InvalidDag(String::from("truncated PBLink")));
                    }
                    links.push(PbLink::decode(&buf[pos..pos + len])?);
                    pos += len;
                }
                (_, wt) => {
                    pos = skip_unknown_field(buf, pos, wt)?;
                }
            }
        }
        Ok(Self { links, data })
    }
}

fn skip_unknown_field(buf: &[u8], pos: usize, wire_type: u64) -> Result<usize, IpfsError> {
    match wire_type {
        0 => {
            let (_, n) = read_uvarint(&buf[pos..])?;
            Ok(pos + n)
        }
        1 => {
            if buf.len().saturating_sub(pos) < 8 {
                return Err(IpfsError::InvalidDag(String::from("truncated fixed64")));
            }
            Ok(pos + 8)
        }
        2 => {
            let (len, n) = read_uvarint(&buf[pos..])?;
            let len = usize::try_from(len)
                .map_err(|_| IpfsError::InvalidDag(String::from("field len overflow")))?;
            let end = pos + n + len;
            if end > buf.len() {
                return Err(IpfsError::InvalidDag(String::from("truncated bytes field")));
            }
            Ok(end)
        }
        5 => {
            if buf.len().saturating_sub(pos) < 4 {
                return Err(IpfsError::InvalidDag(String::from("truncated fixed32")));
            }
            Ok(pos + 4)
        }
        other => Err(IpfsError::InvalidDag(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_unixfs_directory_matches_canonical_kubo_cid() {
        let node = PbNode {
            links: Vec::new(),
            data: Some(UnixFsData::directory().encode()),
        };
        let encoded = node.encode_canonical();
        assert_eq!(encoded, vec![0x0a, 0x02, 0x08, 0x01]);
        let cid = Cid::new_dag_pb(&encoded);
        assert_eq!(
            cid.to_string(),
            "bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354"
        );
        let decoded = PbNode::decode(&encoded).unwrap();
        let ufs = UnixFsData::decode(decoded.data.as_deref().unwrap()).unwrap();
        assert_eq!(ufs.kind, UnixFsType::Directory);
    }

    #[test]
    fn pbnode_sorts_links_before_data_and_roundtrips() {
        let a = Cid::new_raw(b"aaa");
        let b = Cid::new_raw(b"bbb");
        let node = PbNode {
            links: vec![
                PbLink {
                    hash: b,
                    name: Some(String::from("z.txt")),
                    tsize: Some(3),
                },
                PbLink {
                    hash: a,
                    name: Some(String::from("a.txt")),
                    tsize: Some(3),
                },
            ],
            data: Some(UnixFsData::directory().encode()),
        };
        let encoded = node.encode_canonical();
        // Links (field 2 = 0x12) must come before Data (field 1 = 0x0a)
        assert_eq!(encoded[0], 0x12);
        let decoded = PbNode::decode(&encoded).unwrap();
        assert_eq!(decoded.links.len(), 2);
        assert_eq!(decoded.links[0].name.as_deref(), Some("a.txt"));
        assert_eq!(decoded.links[1].name.as_deref(), Some("z.txt"));
    }
}
