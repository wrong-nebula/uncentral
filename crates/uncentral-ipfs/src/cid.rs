//! Pure-Rust IPFS CIDv1 / CIDv0 encoding, decoding, and SHA-256 verification.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::IpfsError;

/// Multicodec code for raw binary leaves (`0x55`).
pub const CODEC_RAW: u64 = 0x55;
/// Multicodec code for IPLD DAG-PB UnixFS nodes (`0x70`).
pub const CODEC_DAG_PB: u64 = 0x70;
/// Multihash code for SHA2-256 (`0x12`).
pub const MH_SHA2_256: u64 = 0x12;

/// Content Identifier (CIDv1, SHA2-256, `raw` or `dag-pb`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cid {
    pub codec: u64,
    pub digest: [u8; 32],
}

impl Cid {
    /// Creates a CIDv1 (`raw`, `0x55`) from raw block bytes.
    pub fn new_raw(bytes: &[u8]) -> Self {
        Self {
            codec: CODEC_RAW,
            digest: Sha256::digest(bytes).into(),
        }
    }

    /// Creates a CIDv1 (`dag-pb`, `0x70`) from serialized DAG-PB bytes.
    pub fn new_dag_pb(bytes: &[u8]) -> Self {
        Self {
            codec: CODEC_DAG_PB,
            digest: Sha256::digest(bytes).into(),
        }
    }

    /// Creates a CIDv1 from a precomputed SHA-256 digest and multicodec.
    pub const fn from_digest(codec: u64, digest: [u8; 32]) -> Self {
        Self { codec, digest }
    }

    /// Verifies that `bytes` hashes to this CID's SHA2-256 digest.
    pub fn verify_bytes(&self, bytes: &[u8]) -> bool {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        actual == self.digest
    }

    /// Encodes the canonical binary CIDv1 bytes (`[0x01, codec_varint, 0x12, 0x20, digest...]`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        write_uvarint(1, &mut out);
        write_uvarint(self.codec, &mut out);
        write_uvarint(MH_SHA2_256, &mut out);
        write_uvarint(32, &mut out);
        out.extend_from_slice(&self.digest);
        out
    }

    /// Parses binary CIDv0 (34 bytes: `0x12 0x20 <32>`) or CIDv1 (`0x01 <codec> 0x12 0x20 <32>`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IpfsError> {
        let (cid, consumed) = Self::read_from_slice(bytes)?;
        if consumed != bytes.len() {
            return Err(IpfsError::InvalidCid(String::from("trailing bytes in CID")));
        }
        Ok(cid)
    }

    /// Reads one binary CID from the start of `bytes`, returning `(Cid, bytes_consumed)`.
    pub fn read_from_slice(bytes: &[u8]) -> Result<(Self, usize), IpfsError> {
        if bytes.len() >= 34 && bytes[0] == 0x12 && bytes[1] == 0x20 {
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&bytes[2..34]);
            return Ok((Self::from_digest(CODEC_DAG_PB, digest), 34));
        }

        let mut pos = 0usize;
        let (version, n) = read_uvarint(&bytes[pos..])?;
        pos += n;
        if version != 1 {
            return Err(IpfsError::InvalidCid(format!(
                "unsupported CID version {version}"
            )));
        }
        let (codec, n) = read_uvarint(&bytes[pos..])?;
        pos += n;
        if codec != CODEC_RAW && codec != CODEC_DAG_PB {
            return Err(IpfsError::InvalidCid(format!(
                "unsupported CID multicodec 0x{codec:x}"
            )));
        }
        let (mh_code, n) = read_uvarint(&bytes[pos..])?;
        pos += n;
        let (mh_len, n) = read_uvarint(&bytes[pos..])?;
        pos += n;
        if mh_code != MH_SHA2_256 || mh_len != 32 {
            return Err(IpfsError::InvalidCid(format!(
                "unsupported multihash (code=0x{mh_code:x}, len={mh_len}); only sha2-256 is supported"
            )));
        }
        if bytes.len().saturating_sub(pos) < 32 {
            return Err(IpfsError::InvalidCid(String::from("truncated CID digest")));
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        Ok((Self::from_digest(codec, digest), pos))
    }

    /// Encodes as canonical multibase base32lower CIDv1 string (`bafy...` / `bafk...`).
    pub fn to_string_v1(&self) -> String {
        let raw = self.to_bytes();
        let mut s = String::with_capacity(1 + raw.len().div_ceil(5) * 8);
        s.push('b');
        base32_encode_lower_nopad(&raw, &mut s);
        s
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_v1())
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cid({})", self.to_string_v1())
    }
}

impl FromStr for Cid {
    type Err = IpfsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let trimmed = trimmed
            .strip_prefix("ipfs://")
            .or_else(|| trimmed.strip_prefix("/ipfs/"))
            .unwrap_or(trimmed)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        if trimmed.is_empty() {
            return Err(IpfsError::InvalidCid(String::from("empty CID")));
        }

        // CIDv0 (`Qm...`, 46 chars base58btc)
        if trimmed.starts_with("Qm") && trimmed.len() == 46 {
            let bytes = base58_decode_btc(trimmed)?;
            return Self::from_bytes(&bytes);
        }

        // Multibase CIDv1
        let mut chars = trimmed.chars();
        let prefix = chars
            .next()
            .ok_or_else(|| IpfsError::InvalidCid(String::from("empty CID")))?;
        let rest = chars.as_str();
        let bytes = match prefix {
            'b' => base32_decode_lower_nopad(rest)?,
            'f' | 'F' => hex::decode(rest)
                .map_err(|e| IpfsError::InvalidCid(format!("invalid hex CID: {e}")))?,
            'z' => base58_decode_btc(rest)?,
            other => {
                return Err(IpfsError::InvalidCid(format!(
                    "unsupported multibase prefix '{other}'"
                )));
            }
        };
        Self::from_bytes(&bytes)
    }
}

impl Serialize for Cid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string_v1())
    }
}

impl<'de> Deserialize<'de> for Cid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Writes an unsigned LEB128 varint.
pub fn write_uvarint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads an unsigned LEB128 varint from `buf`, returning `(value, bytes_consumed)`.
pub fn read_uvarint(buf: &[u8]) -> Result<(u64, usize), IpfsError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        if shift >= 64 {
            return Err(IpfsError::InvalidCid(String::from("varint overflow")));
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, idx + 1));
        }
        shift += 7;
    }
    Err(IpfsError::InvalidCid(String::from("truncated varint")))
}

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_encode_lower_nopad(input: &[u8], out: &mut String) {
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
}

fn base32_decode_lower_nopad(input: &str) -> Result<Vec<u8>, IpfsError> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for ch in input.bytes() {
        let val = match ch {
            b'a'..=b'z' => ch - b'a',
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => (ch - b'2') + 26,
            b'=' => continue,
            _ => {
                return Err(IpfsError::InvalidCid(format!(
                    "invalid base32 byte 0x{ch:02x}"
                )));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_decode_btc(input: &str) -> Result<Vec<u8>, IpfsError> {
    let mut zeros = 0usize;
    for b in input.bytes() {
        if b == b'1' {
            zeros += 1;
        } else {
            break;
        }
    }
    let mut buf = vec![0u8; input.len() * 733 / 1000 + 1];
    let mut length = 0usize;
    for ch in input.bytes() {
        let Some(pos) = BASE58_ALPHABET.iter().position(|&c| c == ch) else {
            return Err(IpfsError::InvalidCid(format!(
                "invalid base58 character '{}'",
                ch as char
            )));
        };
        let mut carry = pos;
        let mut i = 0usize;
        for byte in buf.iter_mut().rev() {
            if carry == 0 && i >= length {
                break;
            }
            carry += 58 * usize::from(*byte);
            *byte = (carry % 256) as u8;
            carry /= 256;
            i += 1;
        }
        length = i;
    }
    let first_nonzero = buf.iter().position(|&b| b != 0).unwrap_or(buf.len());
    let mut out = Vec::with_capacity(zeros + (buf.len() - first_nonzero));
    out.resize(zeros, 0);
    out.extend_from_slice(&buf[first_nonzero..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidv1_matches_kubo_canonical_test_vectors() {
        // `printf "hello world" | ipfs add -Q --cid-version=1 --raw-leaves`
        let cid = Cid::new_raw(b"hello world");
        assert_eq!(
            cid.to_string(),
            "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
        );
        // `printf "hello world\n" | ipfs add -Q --cid-version=1 --raw-leaves`
        assert_eq!(
            Cid::new_raw(b"hello world\n").to_string(),
            "bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4"
        );
        let parsed: Cid = cid.to_string().parse().unwrap();
        assert_eq!(parsed, cid);

        // Empty UnixFS directory (`0x0a 0x02 0x08 0x01`)
        // `ipfs object new unixfs-dir` -> QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn
        // CIDv1 base32 -> bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354
        let empty_dir = Cid::new_dag_pb(&[0x0a, 0x02, 0x08, 0x01]);
        assert_eq!(
            empty_dir.to_string(),
            "bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354"
        );
        let parsed_v0: Cid = "QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn"
            .parse()
            .unwrap();
        assert_eq!(parsed_v0, empty_dir);
    }
}
