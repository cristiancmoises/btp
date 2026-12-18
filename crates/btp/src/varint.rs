//! QUIC-style variable-length integer encoding (RFC 9000 §16).
//!
//! Top two bits of the first byte indicate length:
//! - `00` -> 1 byte,  6-bit value  (0..=63)
//! - `01` -> 2 bytes, 14-bit value (0..=16383)
//! - `10` -> 4 bytes, 30-bit value (`0..=1_073_741_823`)
//! - `11` -> 8 bytes, 62-bit value (`0..=4_611_686_018_427_387_903`)

use crate::{Error, Result};

/// Maximum value representable as a BTP varint (2^62 - 1).
pub const MAX: u64 = (1u64 << 62) - 1;

/// Encode `v` into `out`, returning bytes written.
// Each branch below casts `v` only after checking that it fits.
#[allow(clippy::cast_possible_truncation)]
pub fn encode(v: u64, out: &mut Vec<u8>) -> Result<usize> {
    if v > MAX {
        return Err(Error::VarintOverflow);
    }
    if v < (1 << 6) {
        out.push(v as u8);
        Ok(1)
    } else if v < (1 << 14) {
        let mut b = (v as u16).to_be_bytes();
        b[0] |= 0x40;
        out.extend_from_slice(&b);
        Ok(2)
    } else if v < (1 << 30) {
        let mut b = (v as u32).to_be_bytes();
        b[0] |= 0x80;
        out.extend_from_slice(&b);
        Ok(4)
    } else {
        let mut b = v.to_be_bytes();
        b[0] |= 0xC0;
        out.extend_from_slice(&b);
        Ok(8)
    }
}

/// Decode a varint from `buf`, returning `(value, bytes_consumed)`.
pub fn decode(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf.first().ok_or(Error::Underflow(0))?;
    let tag = first >> 6;
    let len: usize = 1 << tag; // 1, 2, 4, 8
    if buf.len() < len {
        return Err(Error::Underflow(len));
    }
    let masked_first = first & 0x3F;
    let v: u64 = match len {
        1 => u64::from(masked_first),
        2 => {
            let mut b = [0u8; 2];
            b.copy_from_slice(&buf[..2]);
            b[0] = masked_first;
            u64::from(u16::from_be_bytes(b))
        }
        4 => {
            let mut b = [0u8; 4];
            b.copy_from_slice(&buf[..4]);
            b[0] = masked_first;
            u64::from(u32::from_be_bytes(b))
        }
        8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[..8]);
            b[0] = masked_first;
            u64::from_be_bytes(b)
        }
        _ => unreachable!(),
    };
    Ok((v, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_boundaries() {
        let cases = [
            0u64,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX,
        ];
        for v in cases {
            let mut buf = Vec::new();
            let n = encode(v, &mut buf).unwrap();
            assert_eq!(buf.len(), n);
            let (decoded, m) = decode(&buf).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(m, n);
        }
    }

    #[test]
    fn overflow_rejected() {
        let mut buf = Vec::new();
        assert!(encode(MAX + 1, &mut buf).is_err());
    }

    #[test]
    fn underflow_rejected() {
        // 2-byte tag (0x40) but only 1 byte present
        assert!(decode(&[0x40]).is_err());
    }

    #[test]
    fn lengths_correct() {
        let mut b = Vec::new();
        encode(10, &mut b).unwrap();
        assert_eq!(b.len(), 1);
        b.clear();
        encode(1000, &mut b).unwrap();
        assert_eq!(b.len(), 2);
        b.clear();
        encode(100_000, &mut b).unwrap();
        assert_eq!(b.len(), 4);
        b.clear();
        encode(10_000_000_000, &mut b).unwrap();
        assert_eq!(b.len(), 8);
    }
}
