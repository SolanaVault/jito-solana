#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]

#[cfg(any(feature = "sha2", not(any(target_os = "solana", target_arch = "bpf"))))]
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pub use solana_define_syscall::definitions::sol_sha256;
use solana_hash::Hash;

#[cfg(all(target_arch = "x86_64", not(target_os = "solana")))]
mod shani;

#[cfg(any(feature = "sha2", not(any(target_os = "solana", target_arch = "bpf"))))]
#[derive(Clone, Default)]
pub struct Hasher {
    hasher: Sha256,
}

#[cfg(any(feature = "sha2", not(any(target_os = "solana", target_arch = "bpf"))))]
impl Hasher {
    pub fn hash(&mut self, val: &[u8]) {
        self.hasher.update(val);
    }

    pub fn hashv(&mut self, vals: &[&[u8]]) {
        for val in vals {
            self.hash(val);
        }
    }

    pub fn result(self) -> Hash {
        let bytes: [u8; solana_hash::HASH_BYTES] = self.hasher.finalize().into();
        bytes.into()
    }
}

#[cfg(feature = "metrics")]
use core::sync::atomic::AtomicU64;
#[cfg(feature = "metrics")]
pub static METRICS_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "metrics")]
pub static METRICS_MISSES: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];

/// Return a SHA-256 hash of the concatenated slices.
#[inline]
pub fn hashv(vals: &[&[u8]]) -> Hash {
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        #[cfg(all(feature = "metrics", target_arch = "x86_64"))]
        use core::sync::atomic::Ordering;

        #[cfg(target_arch = "x86_64")]
        if let Some(digest) = shani::try_hash(vals) {
            #[cfg(feature = "metrics")]
            {
                let hits = METRICS_HITS.fetch_add(1, Ordering::Relaxed);
                if hits % 10_000 == 0 {
                    log::info!("hashv stats hits {hits}");
                    log::info!("hashv stats misses {:?}", METRICS_MISSES);
                }
            }
            return digest.into();
        }

        #[cfg(all(feature = "metrics", target_arch = "x86_64"))]
        {
            let len = vals
                .iter()
                .fold(0usize, |len, val| len.saturating_add(val.len()));
            METRICS_MISSES[len.saturating_sub(1).min(31)]
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        let mut hasher = Hasher::default();
        hasher.hashv(vals);
        hasher.result()
    }
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        let mut result = [0; solana_hash::HASH_BYTES];
        // SAFETY: the input vectors are valid and the syscall fills the output buffer.
        unsafe {
            sol_sha256(vals.as_ptr().cast(), vals.len() as u64, result.as_mut_ptr());
        }
        Hash::new_from_array(result)
    }
}

/// Return a SHA-256 hash for the given data.
#[inline]
pub fn hash(val: &[u8]) -> Hash {
    hashv(&[val])
}

/// Return the hash of the given hash extended with the given value.
pub fn extend_and_hash(id: &Hash, val: &[u8]) -> Hash {
    if val.is_empty() {
        hash(id.as_ref())
    } else {
        hashv(&[id.as_ref(), val])
    }
}

#[cfg(all(test, not(any(target_os = "solana", target_arch = "bpf"))))]
mod tests {
    use super::*;

    #[test]
    fn public_hashes_match_reference_with_and_without_sha_ni() {
        #[cfg(target_arch = "x86_64")]
        let fast_available = {
            use core::arch::x86_64::{__cpuid, __cpuid_count};
            // Read the advertised bits individually. A virtual CPU can expose SHA
            // while masking a SIMD feature that higher-level detectors infer.
            let max_leaf = __cpuid(0).eax;
            let base = __cpuid(1);
            let sse2 = base.edx & (1 << 26) != 0;
            let ssse3 = base.ecx & (1 << 9) != 0;
            let sse41 = base.ecx & (1 << 19) != 0;
            let sha = max_leaf >= 7 && __cpuid_count(7, 0).ebx & (1 << 29) != 0;
            sha && sse2 && ssse3 && sse41
        };

        // Exercise the same 32 bytes as a single input and as two slices.
        let input: [u8; 32] = core::array::from_fn(|i| i as u8);
        let expected = [
            0x63, 0x0d, 0xcd, 0x29, 0x66, 0xc4, 0x33, 0x66, 0x91, 0x12, 0x54, 0x48, 0xbb, 0xb2,
            0x5b, 0x4f, 0xf4, 0x12, 0xa4, 0x9c, 0x73, 0x2d, 0xb2, 0xc8, 0xab, 0xc1, 0xb8, 0x58,
            0x1b, 0xd7, 0x10, 0xdd,
        ];
        #[cfg(all(feature = "metrics", target_arch = "x86_64"))]
        let counts = || {
            (
                METRICS_HITS.load(core::sync::atomic::Ordering::Relaxed),
                METRICS_MISSES[31].load(core::sync::atomic::Ordering::Relaxed),
            )
        };
        #[cfg(all(feature = "metrics", target_arch = "x86_64"))]
        let (hits, misses) = counts();
        assert_eq!(hash(&input).to_bytes(), expected);
        assert_eq!(hashv(&[&input[..13], &input[13..]]).to_bytes(), expected);
        #[cfg(all(feature = "metrics", target_arch = "x86_64"))]
        assert_eq!(
            counts(),
            (
                hits + u64::from(fast_available),
                misses + 2 - u64::from(fast_available)
            )
        );

        #[cfg(target_arch = "x86_64")]
        assert_eq!(shani::try_hash(&[&input]).is_some(), fast_available);
        assert_eq!(
            hashv(&[]).to_bytes(),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
        assert_eq!(
            hashv(&[b"a", b"", b"bc"]).to_bytes(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        let base = Hash::new_from_array(input);
        assert_eq!(extend_and_hash(&base, &[]).to_bytes(), expected);
        assert_eq!(
            extend_and_hash(&base, b"abc").to_bytes(),
            [
                0x42, 0xfd, 0x4a, 0x8c, 0x52, 0x9f, 0xdb, 0x40, 0x2d, 0x57, 0x7c, 0x70, 0x1b, 0x29,
                0x10, 0x18, 0xf0, 0xb2, 0xc5, 0x22, 0x07, 0xf9, 0x6e, 0x2a, 0x05, 0x74, 0x83, 0xfd,
                0x34, 0x9a, 0x98, 0x68
            ]
        );

        for byte in 0u8..=255 {
            let buffer: [u8; 33] = core::array::from_fn(|i| byte.wrapping_add(i as u8));
            // An unaligned 32-byte input also goes through the specialized backend.
            assert_eq!(
                hash(&buffer[1..]).to_bytes(),
                <[u8; 32]>::from(Sha256::digest(&buffer[1..]))
            );
        }
    }
}
