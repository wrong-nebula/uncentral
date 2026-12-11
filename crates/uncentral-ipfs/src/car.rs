//! CARv1 (Content Addressable aRchive v1) streaming encoder and verifying decoder.

use std::collections::BTreeMap;
use std::io::Write;

use ciborium::Value as CborValue;
use sha2::Digest;

use crate::IpfsError;
use crate::cid::{Cid, read_uvarint, write_uvarint};

/// Encodes a standard CARv1 header containing `roots` (CBOR tag 42 with leading `0x00` multibase byte).
pub fn encode_car_v1_header(roots: &[Cid]) -> Result<Vec<u8>, IpfsError> {
    let root_tags: Vec<CborValue> = roots
        .iter()
        .map(|cid| {
            let mut tagged_bytes = Vec::with_capacity(37);
            tagged_bytes.push(0x00);
            tagged_bytes.extend_from_slice(&cid.to_bytes());
            CborValue::Tag(42, Box::new(CborValue::Bytes(tagged_bytes)))
        })
        .collect();
    let header_map = CborValue::Map(vec![
        (
            CborValue::Text(String::from("roots")),
            CborValue::Array(root_tags),
        ),
        (
            CborValue::Text(String::from("version")),
            CborValue::Integer(1.into()),
        ),
    ]);
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&header_map, &mut cbor_bytes)
        .map_err(|e| IpfsError::InvalidCar(format!("CAR header encode error: {e}")))?;
    let mut out = Vec::with_capacity(cbor_bytes.len() + 8);
    write_uvarint(cbor_bytes.len() as u64, &mut out);
    out.extend_from_slice(&cbor_bytes);
    Ok(out)
}

/// Writes one CARv1 block section (`varint(cid.len + data.len) || cid_bytes || data`).
pub fn write_car_v1_block<W: Write>(
    writer: &mut W,
    cid: &Cid,
    data: &[u8],
) -> Result<(), IpfsError> {
    let cid_bytes = cid.to_bytes();
    let section_len = (cid_bytes.len() + data.len()) as u64;
    let mut len_buf = Vec::with_capacity(10);
    write_uvarint(section_len, &mut len_buf);
    writer.write_all(&len_buf)?;
    writer.write_all(&cid_bytes)?;
    writer.write_all(data)?;
    Ok(())
}

/// Map of verified CIDs to raw block payloads decoded from a CARv1 stream.
pub type CarV1Blocks = BTreeMap<Cid, Vec<u8>>;

/// Decodes and SHA-256-verifies all blocks in a CARv1 byte buffer.
pub fn decode_and_verify_car_v1(bytes: &[u8]) -> Result<(Vec<Cid>, CarV1Blocks), IpfsError> {
    let mut pos = 0usize;
    let (header_len, n) = read_uvarint(bytes)?;
    pos += n;
    let header_len = usize::try_from(header_len)
        .map_err(|_| IpfsError::InvalidCar(String::from("CAR header length overflow")))?;
    if bytes.len().saturating_sub(pos) < header_len {
        return Err(IpfsError::InvalidCar(String::from("truncated CAR header")));
    }
    let header_val: CborValue = ciborium::from_reader(&bytes[pos..pos + header_len])
        .map_err(|e| IpfsError::InvalidCar(format!("invalid CAR CBOR header: {e}")))?;
    pos += header_len;

    let mut roots = Vec::new();
    if let CborValue::Map(entries) = header_val {
        for (k, v) in entries {
            if let CborValue::Text(key) = k {
                if key == "version"
                    && let CborValue::Integer(ver) = v
                    && i128::from(ver) != 1
                {
                    return Err(IpfsError::InvalidCar(format!(
                        "unsupported CAR version {}",
                        i128::from(ver)
                    )));
                }
                if key == "roots"
                    && let CborValue::Array(arr) = v
                {
                    for item in arr {
                        if let CborValue::Tag(42, inner) = item
                            && let CborValue::Bytes(mut raw) = *inner
                        {
                            if raw.first() == Some(&0x00) {
                                raw.remove(0);
                            }
                            roots.push(Cid::from_bytes(&raw)?);
                        }
                    }
                }
            }
        }
    }

    let mut blocks = BTreeMap::new();
    while pos < bytes.len() {
        let (sec_len, n) = read_uvarint(&bytes[pos..])?;
        pos += n;
        let sec_len = usize::try_from(sec_len)
            .map_err(|_| IpfsError::InvalidCar(String::from("CAR block len overflow")))?;
        if bytes.len().saturating_sub(pos) < sec_len {
            return Err(IpfsError::InvalidCar(String::from("truncated CAR block")));
        }
        let section = &bytes[pos..pos + sec_len];
        pos += sec_len;
        let (cid, cid_len) = Cid::read_from_slice(section)?;
        let data = &section[cid_len..];
        if !cid.verify_bytes(data) {
            return Err(IpfsError::DigestMismatch {
                expected: cid.to_string(),
                actual: Cid::from_digest(
                    cid.codec,
                    sha2::Digest::finalize(sha2::Sha256::new_with_prefix(data)).into(),
                )
                .to_string(),
            });
        }
        blocks.insert(cid, data.to_vec());
    }

    Ok((roots, blocks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn car_v1_roundtrip_and_rejects_tampered_block() {
        let cid = Cid::new_raw(b"verified ipfs weights");
        let mut car = encode_car_v1_header(&[cid]).unwrap();
        write_car_v1_block(&mut car, &cid, b"verified ipfs weights").unwrap();

        let (roots, blocks) = decode_and_verify_car_v1(&car).unwrap();
        assert_eq!(roots, vec![cid]);
        assert_eq!(blocks.get(&cid).unwrap(), b"verified ipfs weights");

        // Corrupt the last byte -> must fail SHA-256 verification
        let last = car.len() - 1;
        car[last] ^= 0xff;
        assert!(matches!(
            decode_and_verify_car_v1(&car),
            Err(IpfsError::DigestMismatch { .. })
        ));
    }
}
