//! Shannon entropy, used to measure sections and whole files.

/// Shannon entropy in bits per byte (0.0 for empty input, 8.0 maximum).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let probability = count as f64 / len;
            entropy -= probability * probability.log2();
        }
    }
    entropy
}

/// Round to four decimals for stable, readable reports.
pub fn round_entropy(entropy: f64) -> f64 {
    (entropy * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_uniform() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0u8; 1024]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn biased_data_has_lower_entropy() {
        let mut data = vec![0u8; 1000];
        data.extend_from_slice(&[1u8; 24]);
        let entropy = shannon_entropy(&data);
        assert!(entropy > 0.0 && entropy < 2.0);
    }

    #[test]
    fn rounding_is_stable() {
        assert_eq!(round_entropy(7.123456), 7.1235);
        assert_eq!(round_entropy(0.0), 0.0);
    }
}
