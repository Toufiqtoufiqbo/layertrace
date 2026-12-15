//! Bounds-checked little/big-endian readers.
//!
//! Every accessor returns `Option`, so malformed offsets simply stop parsing
//! instead of panicking.

#[derive(Debug, Clone, Copy)]
pub struct Bytes<'a> {
    data: &'a [u8],
}

impl<'a> Bytes<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn slice(&self, offset: usize, len: usize) -> Option<&'a [u8]> {
        let end = offset.checked_add(len)?;
        self.data.get(offset..end)
    }

    pub fn u8(&self, offset: usize) -> Option<u8> {
        self.data.get(offset).copied()
    }

    pub fn u16_le(&self, offset: usize) -> Option<u16> {
        let raw = self.slice(offset, 2)?;
        Some(u16::from_le_bytes([raw[0], raw[1]]))
    }

    pub fn u16_be(&self, offset: usize) -> Option<u16> {
        let raw = self.slice(offset, 2)?;
        Some(u16::from_be_bytes([raw[0], raw[1]]))
    }

    pub fn u32_le(&self, offset: usize) -> Option<u32> {
        let raw = self.slice(offset, 4)?;
        Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub fn u32_be(&self, offset: usize) -> Option<u32> {
        let raw = self.slice(offset, 4)?;
        Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub fn u64_le(&self, offset: usize) -> Option<u64> {
        let raw = self.slice(offset, 8)?;
        Some(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    pub fn u64_be(&self, offset: usize) -> Option<u64> {
        let raw = self.slice(offset, 8)?;
        Some(u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    /// NUL-terminated ASCII string, bounded by `max_len` and the buffer end.
    pub fn c_str(&self, offset: usize, max_len: usize) -> Option<String> {
        let rest = self.data.get(offset..)?;
        let limit = rest.len().min(max_len);
        let window = &rest[..limit];
        let end = window.iter().position(|byte| *byte == 0).unwrap_or(limit);
        let raw = &window[..end];
        if raw.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(raw).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_respect_bounds() {
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let bytes = Bytes::new(&data);
        assert_eq!(bytes.u16_le(0), Some(0x0201));
        assert_eq!(bytes.u16_be(0), Some(0x0102));
        assert_eq!(bytes.u32_le(4), Some(0x08070605));
        assert_eq!(bytes.u32_le(5), None);
        assert_eq!(bytes.u64_le(1), None);
        assert_eq!(bytes.u64_le(0), Some(0x0807060504030201));
        assert_eq!(bytes.slice(7, 2), None);
        assert_eq!(bytes.slice(7, 1), Some(&[8u8][..]));
    }

    #[test]
    fn reads_bounded_strings() {
        let data = b"abc\0def";
        let bytes = Bytes::new(data);
        assert_eq!(bytes.c_str(0, 32), Some("abc".into()));
        assert_eq!(bytes.c_str(4, 2), Some("de".into()));
        assert_eq!(bytes.c_str(4, 0), None);
        assert_eq!(bytes.c_str(100, 8), None);
        assert_eq!(bytes.c_str(3, 8), None);
    }
}
