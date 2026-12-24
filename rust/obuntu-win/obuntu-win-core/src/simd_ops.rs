//! Runtime-dispatched x86_64 SIMD hot paths (AVX2 / SSE4.2 / SSE2) with bit-exact
//! portable Rust fallbacks for CPU-bound inner loops in Obuntu for Windows:
//! - Hardware SSE4.2 CRC32C hashing (`_mm_crc32_u64` / `_mm_crc32_u8`) for NTFS index & cache integrity
//! - AVX2 / SSE2 ASCII case-folding (`ascii_lowercase_into`)
//! - SSE2 UTF-16LE -> lowercase ASCII fast path (`utf16le_ascii_to_lower_bytes`) for Win32 MFT/USN records
//! - AVX2 / SSE2 dual-anchor subslice search (`find_subslice_simd`) for <3 ms 500k-file search
//! - AVX2 / SSE2 BGRA32 framebuffer dimming (`darken_bgra32_scale_simd`) for <1 ms 4K snip overlay

/// Reports the highest x86_64 SIMD tier active on this CPU at runtime.
pub fn active_simd_tier() -> &'static str {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let avx2 = std::arch::is_x86_feature_detected!("avx2");
        let sse42 = std::arch::is_x86_feature_detected!("sse4.2");
        let sse2 = std::arch::is_x86_feature_detected!("sse2");
        return match (avx2, sse42, sse2) {
            (true, true, _) => "avx2+sse4.2",
            (true, false, _) => "avx2",
            (false, true, _) => "sse4.2+sse2",
            (false, false, true) => "sse2",
            _ => "scalar",
        };
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        "scalar"
    }
}

// ============================================================================
// 1. Hardware-Accelerated CRC32C (Castagnoli, poly 0x82F63B78)
// ============================================================================

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Portable software Castagnoli CRC32C (bit-exact reference for hardware SSE4.2 path).
pub fn crc32c_scalar(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42_x86_64(data: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc = !0u64;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 8 {
        let chunk = core::ptr::read_unaligned(ptr as *const u64);
        crc = _mm_crc32_u64(crc, chunk);
        ptr = ptr.add(8);
        rem -= 8;
    }
    let mut crc32 = crc as u32;
    while rem > 0 {
        crc32 = _mm_crc32_u8(crc32, *ptr);
        ptr = ptr.add(1);
        rem -= 1;
    }
    !crc32
}

/// Computes CRC32C (Castagnoli) using x86_64 SSE4.2 hardware `crc32q` when available.
pub fn crc32c_fast(data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            return unsafe { crc32c_sse42_x86_64(data) };
        }
    }
    crc32c_scalar(data)
}

// ============================================================================
// 2. Vectorized ASCII Lowercasing
// ============================================================================

/// Portable scalar ASCII lowercase append.
pub fn ascii_lowercase_scalar_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.reserve(src.len());
    for &b in src {
        dst.push(b.to_ascii_lowercase());
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn ascii_lowercase_avx2(src: &[u8], dst: *mut u8) {
    use core::arch::x86_64::*;
    let len = src.len();
    let mut i = 0usize;
    // Signed comparison trick: (b - 'A' - 128) < ('Z' - 'A' + 1 - 128)
    let sub_a = _mm256_set1_epi8((b'A' as i8).wrapping_add(i8::MIN));
    let upper_bound = _mm256_set1_epi8((26i8).wrapping_add(i8::MIN));
    let bit_20 = _mm256_set1_epi8(0x20);

    while i + 32 <= len {
        let v = _mm256_loadu_si256(src.as_ptr().add(i) as *const __m256i);
        let shifted = _mm256_sub_epi8(v, sub_a);
        let is_upper = _mm256_cmpgt_epi8(upper_bound, shifted);
        let add = _mm256_and_si256(is_upper, bit_20);
        let lowered = _mm256_or_si256(v, add);
        _mm256_storeu_si256(dst.add(i) as *mut __m256i, lowered);
        i += 32;
    }
    while i < len {
        *dst.add(i) = (*src.get_unchecked(i)).to_ascii_lowercase();
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn ascii_lowercase_sse2(src: &[u8], dst: *mut u8) {
    use core::arch::x86_64::*;
    let len = src.len();
    let mut i = 0usize;
    let sub_a = _mm_set1_epi8((b'A' as i8).wrapping_add(i8::MIN));
    let upper_bound = _mm_set1_epi8((26i8).wrapping_add(i8::MIN));
    let bit_20 = _mm_set1_epi8(0x20);

    while i + 16 <= len {
        let v = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
        let shifted = _mm_sub_epi8(v, sub_a);
        let is_upper = _mm_cmplt_epi8(shifted, upper_bound);
        let add = _mm_and_si128(is_upper, bit_20);
        let lowered = _mm_or_si128(v, add);
        _mm_storeu_si128(dst.add(i) as *mut __m128i, lowered);
        i += 16;
    }
    while i < len {
        *dst.add(i) = (*src.get_unchecked(i)).to_ascii_lowercase();
        i += 1;
    }
}

/// Appends ASCII-lowercased bytes of `src` into `dst` using AVX2/SSE2 when available.
pub fn ascii_lowercase_into(src: &[u8], dst: &mut Vec<u8>) {
    if src.is_empty() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if src.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            let old_len = dst.len();
            dst.reserve(src.len());
            unsafe {
                ascii_lowercase_avx2(src, dst.as_mut_ptr().add(old_len));
                dst.set_len(old_len + src.len());
            }
            return;
        }
        if src.len() >= 16 && std::arch::is_x86_feature_detected!("sse2") {
            let old_len = dst.len();
            dst.reserve(src.len());
            unsafe {
                ascii_lowercase_sse2(src, dst.as_mut_ptr().add(old_len));
                dst.set_len(old_len + src.len());
            }
            return;
        }
    }
    ascii_lowercase_scalar_into(src, dst);
}

// ============================================================================
// 3. Vectorized UTF-16LE -> Lowercase ASCII Fast Path (NTFS MFT/USN Ingest)
// ============================================================================

/// Scalar UTF-16LE -> lowercase ASCII converter. Returns `false` and restores `dst` if any unit >= 0x80.
pub fn utf16le_ascii_to_lower_scalar(src: &[u16], dst: &mut Vec<u8>) -> bool {
    let start = dst.len();
    dst.reserve(src.len());
    for &u in src {
        if u >= 0x80 {
            dst.truncate(start);
            return false;
        }
        dst.push((u as u8).to_ascii_lowercase());
    }
    true
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn utf16le_ascii_to_lower_sse2(src: &[u16], dst: &mut Vec<u8>) -> bool {
    use core::arch::x86_64::*;
    let start = dst.len();
    dst.reserve(src.len());
    let out_ptr = dst.as_mut_ptr().add(start);

    let non_ascii_mask = _mm_set1_epi16(0xFF80u16 as i16);
    let sub_a = _mm_set1_epi8((b'A' as i8).wrapping_add(i8::MIN));
    let upper_bound = _mm_set1_epi8((26i8).wrapping_add(i8::MIN));
    let bit_20 = _mm_set1_epi8(0x20);

    let len = src.len();
    let mut i = 0usize;
    while i + 16 <= len {
        let lo = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
        let hi = _mm_loadu_si128(src.as_ptr().add(i + 8) as *const __m128i);
        let combined = _mm_or_si128(lo, hi);
        if _mm_movemask_epi8(_mm_and_si128(combined, non_ascii_mask)) != 0 {
            // Non-ASCII code unit detected in this 16-char block
            return false;
        }
        let packed = _mm_packus_epi16(lo, hi);
        let shifted = _mm_sub_epi8(packed, sub_a);
        let is_upper = _mm_cmplt_epi8(shifted, upper_bound);
        let lowered = _mm_or_si128(packed, _mm_and_si128(is_upper, bit_20));
        _mm_storeu_si128(out_ptr.add(i) as *mut __m128i, lowered);
        i += 16;
    }
    while i < len {
        let u = *src.get_unchecked(i);
        if u >= 0x80 {
            return false;
        }
        *out_ptr.add(i) = (u as u8).to_ascii_lowercase();
        i += 1;
    }
    dst.set_len(start + len);
    true
}

/// Fast path for converting Win32 UTF-16LE filenames (`USN_RECORD_V2`, `WIN32_FIND_DATAW`)
/// into lowercased ASCII bytes without intermediate `String` allocation.
/// Returns `true` if all code units were ASCII (`< 0x80`); otherwise restores `dst` and returns `false`.
pub fn utf16le_ascii_to_lower_bytes(src: &[u16], dst: &mut Vec<u8>) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if src.len() >= 16 && std::arch::is_x86_feature_detected!("sse2") {
            return unsafe { utf16le_ascii_to_lower_sse2(src, dst) };
        }
    }
    utf16le_ascii_to_lower_scalar(src, dst)
}

// ============================================================================
// 4. Vectorized Dual-Anchor Subslice Search (AVX2 / SSE2)
// ============================================================================

/// Scalar reference subslice finder.
pub fn find_subslice_scalar(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_subslice_avx2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    use core::arch::x86_64::*;
    let nlen = needle.len();
    let hlen = haystack.len();
    let limit = hlen - nlen;
    let first = _mm256_set1_epi8(needle[0] as i8);
    let last = _mm256_set1_epi8(needle[nlen - 1] as i8);
    let mut i = 0usize;

    while i + 32 <= limit + 1 {
        let blk_first = _mm256_loadu_si256(haystack.as_ptr().add(i) as *const __m256i);
        let blk_last = _mm256_loadu_si256(haystack.as_ptr().add(i + nlen - 1) as *const __m256i);
        let eq = _mm256_and_si256(
            _mm256_cmpeq_epi8(blk_first, first),
            _mm256_cmpeq_epi8(blk_last, last),
        );
        let mut mask = _mm256_movemask_epi8(eq) as u32;
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let pos = i + bit;
            if nlen <= 2 || &haystack[pos + 1..pos + nlen - 1] == &needle[1..nlen - 1] {
                return Some(pos);
            }
            mask &= mask - 1;
        }
        i += 32;
    }
    find_subslice_scalar(&haystack[i..], needle).map(|off| i + off)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn find_subslice_sse2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    use core::arch::x86_64::*;
    let nlen = needle.len();
    let hlen = haystack.len();
    let limit = hlen - nlen;
    let first = _mm_set1_epi8(needle[0] as i8);
    let last = _mm_set1_epi8(needle[nlen - 1] as i8);
    let mut i = 0usize;

    while i + 16 <= limit + 1 {
        let blk_first = _mm_loadu_si128(haystack.as_ptr().add(i) as *const __m128i);
        let blk_last = _mm_loadu_si128(haystack.as_ptr().add(i + nlen - 1) as *const __m128i);
        let eq = _mm_and_si128(
            _mm_cmpeq_epi8(blk_first, first),
            _mm_cmpeq_epi8(blk_last, last),
        );
        let mut mask = _mm_movemask_epi8(eq) as u32;
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let pos = i + bit;
            if nlen <= 2 || &haystack[pos + 1..pos + nlen - 1] == &needle[1..nlen - 1] {
                return Some(pos);
            }
            mask &= mask - 1;
        }
        i += 16;
    }
    find_subslice_scalar(&haystack[i..], needle).map(|off| i + off)
}

/// Finds the first occurrence of `needle` in `haystack` using AVX2/SSE2 dual-anchor matching.
pub fn find_subslice_simd(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let span = haystack.len() - needle.len() + 1;
        if span >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { find_subslice_avx2(haystack, needle) };
        }
        if span >= 16 && std::arch::is_x86_feature_detected!("sse2") {
            return unsafe { find_subslice_sse2(haystack, needle) };
        }
    }
    find_subslice_scalar(haystack, needle)
}

// ============================================================================
// 5. Vectorized BGRA32 Framebuffer Dimming (4K Snip Overlay Hot Path)
// ============================================================================

/// Portable scalar reference: scales B, G, R by `(ch * scale_256) >> 8`, keeping alpha unchanged.
pub fn darken_bgra32_scale_scalar(buf: &mut [u8], scale_256: u8) {
    let s = scale_256 as u16;
    for px in buf.chunks_exact_mut(4) {
        px[0] = ((px[0] as u16 * s) >> 8) as u8;
        px[1] = ((px[1] as u16 * s) >> 8) as u8;
        px[2] = ((px[2] as u16 * s) >> 8) as u8;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn darken_bgra32_scale_avx2(buf: &mut [u8], scale_256: u8) {
    use core::arch::x86_64::*;
    let zero = _mm256_setzero_si256();
    let s = scale_256 as i16;
    // Per-pixel 16-bit lane multipliers: [B=s, G=s, R=s, A=256] repeated
    let mult = _mm256_setr_epi16(
        s, s, s, 256, s, s, s, 256, s, s, s, 256, s, s, s, 256,
    );
    let len = buf.len() & !3;
    let mut i = 0usize;
    while i + 32 <= len {
        let p = buf.as_mut_ptr().add(i) as *mut __m256i;
        let v = _mm256_loadu_si256(p);
        let lo = _mm256_unpacklo_epi8(v, zero);
        let hi = _mm256_unpackhi_epi8(v, zero);
        let lo_scaled = _mm256_srli_epi16(_mm256_mullo_epi16(lo, mult), 8);
        let hi_scaled = _mm256_srli_epi16(_mm256_mullo_epi16(hi, mult), 8);
        let packed = _mm256_packus_epi16(lo_scaled, hi_scaled);
        _mm256_storeu_si256(p, packed);
        i += 32;
    }
    if i < len {
        darken_bgra32_scale_scalar(&mut buf[i..len], scale_256);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn darken_bgra32_scale_sse2(buf: &mut [u8], scale_256: u8) {
    use core::arch::x86_64::*;
    let zero = _mm_setzero_si128();
    let s = scale_256 as i16;
    let mult = _mm_setr_epi16(s, s, s, 256, s, s, s, 256);
    let len = buf.len() & !3;
    let mut i = 0usize;
    while i + 16 <= len {
        let p = buf.as_mut_ptr().add(i) as *mut __m128i;
        let v = _mm_loadu_si128(p);
        let lo = _mm_unpacklo_epi8(v, zero);
        let hi = _mm_unpackhi_epi8(v, zero);
        let lo_scaled = _mm_srli_epi16(_mm_mullo_epi16(lo, mult), 8);
        let hi_scaled = _mm_srli_epi16(_mm_mullo_epi16(hi, mult), 8);
        let packed = _mm_packus_epi16(lo_scaled, hi_scaled);
        _mm_storeu_si128(p, packed);
        i += 16;
    }
    if i < len {
        darken_bgra32_scale_scalar(&mut buf[i..len], scale_256);
    }
}

/// Scales RGB channels of BGRA32 pixels by `scale_256 / 256` while preserving alpha.
/// Uses AVX2 (8 pixels/iter) or SSE2 (4 pixels/iter) on x86_64.
pub fn darken_bgra32_scale_simd(buf: &mut [u8], scale_256: u8) {
    #[cfg(target_arch = "x86_64")]
    {
        if buf.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            unsafe { darken_bgra32_scale_avx2(buf, scale_256) };
            return;
        }
        if buf.len() >= 16 && std::arch::is_x86_feature_detected!("sse2") {
            unsafe { darken_bgra32_scale_sse2(buf, scale_256) };
            return;
        }
    }
    darken_bgra32_scale_scalar(buf, scale_256);
}

/// Applies Obuntu's ~45% brightness obsidian dim veil (`115/256 = 44.92%`) to a 32bpp BGRA DIB.
pub fn darken_bgra32_obsidian_veil(buf: &mut [u8]) {
    darken_bgra32_scale_simd(buf, 115);
}
