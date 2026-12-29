//! Pure-Rust, zero-dependency, WASM-compatible ISO/IEC 18004 QR Code encoder.
//!
//! Supports Byte-mode encoding across Versions `1..=40` and all four ISO/IEC 18004
//! error correction levels (`L`, `M`, `Q`, `H`), with exact GF(256) Reed-Solomon
//! block interleaving, function patterns, BCH(15,5) format information, BCH(18,6)
//! version information (`V >= 7`), all 8 data masks with N1+N2+N3+N4 penalty
//! evaluation, CSP-safe SVG output, and UTF-8 half-block terminal rendering.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Minimum supported QR symbol version.
pub const MIN_QR_VERSION: u8 = 1;

/// Maximum supported QR symbol version (ISO/IEC 18004 full specification).
pub const MAX_QR_VERSION: u8 = 40;

/// Standard ISO/IEC 18004 quiet zone width in modules.
pub const DEFAULT_QR_QUIET_ZONE: usize = 4;

/// ISO/IEC 18004 error correction level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EcLevel {
    /// ~7% error recovery capacity.
    L,
    /// ~15% error recovery capacity.
    M,
    /// ~25% error recovery capacity.
    Q,
    /// ~30% error recovery capacity.
    H,
}

impl EcLevel {
    /// Table index `(0=L, 1=M, 2=Q, 3=H)`.
    const fn table_index(self) -> usize {
        match self {
            Self::L => 0,
            Self::M => 1,
            Self::Q => 2,
            Self::H => 3,
        }
    }

    /// ISO/IEC 18004 2-bit format-info indicator (`L=01, M=00, Q=11, H=10`).
    const fn format_bits(self) -> u16 {
        match self {
            Self::L => 0b01,
            Self::M => 0b00,
            Self::Q => 0b11,
            Self::H => 0b10,
        }
    }
}

/// Errors produced during QR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrError {
    /// Payload exceeds the maximum Byte-mode capacity for the selected EC level.
    PayloadTooLarge { len: usize, max_bytes: usize },
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { len, max_bytes } => write!(
                f,
                "QR payload ({len} bytes) exceeds maximum capacity ({max_bytes} bytes)"
            ),
        }
    }
}

impl core::error::Error for QrError {}

/// An encoded ISO/IEC 18004 QR Code symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrCode {
    version: u8,
    ec_level: EcLevel,
    mask: u8,
    size: usize,
    /// Row-major `size * size` grid (`true` = dark module, `false` = light module).
    modules: Vec<bool>,
}

impl QrCode {
    /// Encode raw bytes in ISO/IEC 18004 Byte mode using the smallest version (`1..=40`)
    /// that fits at the requested [`EcLevel`].
    pub fn encode_bytes(data: &[u8], ec_level: EcLevel) -> Result<Self, QrError> {
        let version = select_version(data.len(), ec_level)?;
        Ok(encode_version(data, version, ec_level))
    }

    /// Encode a UTF-8 string in Byte mode at the requested [`EcLevel`].
    pub fn encode_str(text: &str, ec_level: EcLevel) -> Result<Self, QrError> {
        Self::encode_bytes(text.as_bytes(), ec_level)
    }

    /// Encode raw bytes with automatic EC selection:
    /// - Uses [`EcLevel::M`] when the symbol fits within Version `<= 14` (compact, resilient).
    /// - Falls back to [`EcLevel::L`] for larger payloads (up to 2,953 bytes at Version 40).
    pub fn encode_auto(data: &[u8]) -> Result<Self, QrError> {
        if let Ok(v) = select_version(data.len(), EcLevel::M)
            && v <= 14
        {
            return Ok(encode_version(data, v, EcLevel::M));
        }
        Self::encode_bytes(data, EcLevel::L)
    }

    /// Symbol version (`1..=40`).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Error correction level used to encode this symbol.
    pub fn ec_level(&self) -> EcLevel {
        self.ec_level
    }

    /// Selected ISO/IEC 18004 data mask pattern (`0..=7`).
    pub fn mask(&self) -> u8 {
        self.mask
    }

    /// Width and height of the QR symbol in modules (`4 * version + 17`).
    pub fn size(&self) -> usize {
        self.size
    }

    /// Return `true` if the module at `(x, y)` (`0 <= x, y < size`) is dark.
    pub fn module(&self, x: usize, y: usize) -> bool {
        debug_assert!(x < self.size && y < self.size);
        self.modules[y * self.size + x]
    }

    /// Render a CSP-safe SVG (`<svg class="eps-pair-qr" ...>`) with zero inline styles
    /// or scripts and a `quiet_zone`-module white border on all sides.
    pub fn to_svg(&self, quiet_zone: usize) -> String {
        let dim = self.size + quiet_zone * 2;
        let mut path = String::with_capacity(self.size * self.size * 4);
        for y in 0..self.size {
            let py = y + quiet_zone;
            let mut x = 0;
            while x < self.size {
                if self.module(x, y) {
                    let start_x = x;
                    while x < self.size && self.module(x, y) {
                        x += 1;
                    }
                    let run = x - start_x;
                    let px = start_x + quiet_zone;
                    use fmt::Write as _;
                    let _ = write!(path, "M{px},{py}h{run}v1h-{run}z");
                } else {
                    x += 1;
                }
            }
        }
        format!(
            "<svg class=\"eps-pair-qr\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR Code\"><rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\"{path}\"/></svg>"
        )
    }

    /// Render crisp UTF-8 Unicode half-block terminal art (`█`, `▀`, `▄`, ` `) with a
    /// `quiet_zone`-module border.
    ///
    /// Uses standard dark-terminal polarity (`light = █`, `dark = ' '`, matching `qrencode -t UTF8`)
    /// so the quiet zone forms a visible white border around dark modules on dark terminals while
    /// preserving the right-hand quiet zone against trailing-whitespace stripping.
    pub fn to_terminal_utf8(&self, quiet_zone: usize) -> String {
        self.render_terminal_utf8(quiet_zone, true)
    }

    /// Render crisp UTF-8 Unicode half-block terminal art (`█`, `▀`, `▄`, ` `) with
    /// light-background polarity (`dark = █`, `light = ' '`).
    pub fn to_terminal_utf8_light_bg(&self, quiet_zone: usize) -> String {
        self.render_terminal_utf8(quiet_zone, false)
    }

    fn render_terminal_utf8(&self, quiet_zone: usize, invert_for_dark_terminal: bool) -> String {
        let total = self.size + quiet_zone * 2;
        let is_filled = |x: usize, y: usize| -> bool {
            let dark = if x >= quiet_zone
                && y >= quiet_zone
                && x < quiet_zone + self.size
                && y < quiet_zone + self.size
            {
                self.module(x - quiet_zone, y - quiet_zone)
            } else {
                false
            };
            if invert_for_dark_terminal {
                !dark
            } else {
                dark
            }
        };

        let mut out = String::with_capacity((total + 1) * (total / 2 + 1) * 3);
        let mut y = 0;
        while y < total {
            for x in 0..total {
                let top = is_filled(x, y);
                let bottom = if y + 1 < total {
                    is_filled(x, y + 1)
                } else {
                    invert_for_dark_terminal
                };
                let ch = match (top, bottom) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            if y + 2 < total {
                out.push('\n');
            }
            y += 2;
        }
        out
    }
}

// -----------------------------------------------------------------------------
// ISO/IEC 18004 Parameters (Versions 1..=40, EC Levels L/M/Q/H)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct RsBlockSpec {
    ec_cw_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
}

impl RsBlockSpec {
    const fn total_data_cw(self) -> usize {
        self.g1_blocks * self.g1_data_cw + self.g2_blocks * self.g2_data_cw
    }
}

const fn rs(ec: usize, g1_b: usize, g1_d: usize, g2_b: usize, g2_d: usize) -> RsBlockSpec {
    RsBlockSpec {
        ec_cw_per_block: ec,
        g1_blocks: g1_b,
        g1_data_cw: g1_d,
        g2_blocks: g2_b,
        g2_data_cw: g2_d,
    }
}

/// ISO/IEC 18004 Table 9: Reed-Solomon block specifications indexed by `[version - 1][ec_idx]`.
const RS_SPECS: [[RsBlockSpec; 4]; 40] = [
    // V1
    [
        rs(7, 1, 19, 0, 0),
        rs(10, 1, 16, 0, 0),
        rs(13, 1, 13, 0, 0),
        rs(17, 1, 9, 0, 0),
    ],
    // V2
    [
        rs(10, 1, 34, 0, 0),
        rs(16, 1, 28, 0, 0),
        rs(22, 1, 22, 0, 0),
        rs(28, 1, 16, 0, 0),
    ],
    // V3
    [
        rs(15, 1, 55, 0, 0),
        rs(26, 1, 44, 0, 0),
        rs(18, 2, 17, 0, 0),
        rs(22, 2, 13, 0, 0),
    ],
    // V4
    [
        rs(20, 1, 80, 0, 0),
        rs(18, 2, 32, 0, 0),
        rs(26, 2, 24, 0, 0),
        rs(16, 4, 9, 0, 0),
    ],
    // V5
    [
        rs(26, 1, 108, 0, 0),
        rs(24, 2, 43, 0, 0),
        rs(18, 2, 15, 2, 16),
        rs(22, 2, 11, 2, 12),
    ],
    // V6
    [
        rs(18, 2, 68, 0, 0),
        rs(16, 4, 27, 0, 0),
        rs(24, 4, 19, 0, 0),
        rs(28, 4, 15, 0, 0),
    ],
    // V7
    [
        rs(20, 2, 78, 0, 0),
        rs(18, 4, 31, 0, 0),
        rs(18, 2, 14, 4, 15),
        rs(26, 4, 13, 1, 14),
    ],
    // V8
    [
        rs(24, 2, 97, 0, 0),
        rs(22, 2, 38, 2, 39),
        rs(22, 4, 18, 2, 19),
        rs(26, 4, 14, 2, 15),
    ],
    // V9
    [
        rs(30, 2, 116, 0, 0),
        rs(22, 3, 36, 2, 37),
        rs(20, 4, 16, 4, 17),
        rs(24, 4, 12, 4, 13),
    ],
    // V10
    [
        rs(18, 2, 68, 2, 69),
        rs(26, 4, 43, 1, 44),
        rs(24, 6, 19, 2, 20),
        rs(28, 6, 15, 2, 16),
    ],
    // V11
    [
        rs(20, 4, 81, 0, 0),
        rs(30, 1, 50, 4, 51),
        rs(28, 4, 22, 4, 23),
        rs(24, 3, 12, 8, 13),
    ],
    // V12
    [
        rs(24, 2, 92, 2, 93),
        rs(22, 6, 36, 2, 37),
        rs(26, 4, 20, 6, 21),
        rs(28, 7, 14, 4, 15),
    ],
    // V13
    [
        rs(26, 4, 107, 0, 0),
        rs(22, 8, 37, 1, 38),
        rs(24, 8, 20, 4, 21),
        rs(22, 12, 11, 4, 12),
    ],
    // V14
    [
        rs(30, 3, 115, 1, 116),
        rs(24, 4, 40, 5, 41),
        rs(20, 11, 16, 5, 17),
        rs(24, 11, 12, 5, 13),
    ],
    // V15
    [
        rs(22, 5, 87, 1, 88),
        rs(24, 5, 41, 5, 42),
        rs(30, 5, 24, 7, 25),
        rs(24, 11, 12, 7, 13),
    ],
    // V16
    [
        rs(24, 5, 98, 1, 99),
        rs(28, 7, 45, 3, 46),
        rs(24, 15, 19, 2, 20),
        rs(30, 3, 15, 13, 16),
    ],
    // V17
    [
        rs(28, 1, 107, 5, 108),
        rs(28, 10, 46, 1, 47),
        rs(28, 1, 22, 15, 23),
        rs(28, 2, 14, 17, 15),
    ],
    // V18
    [
        rs(30, 5, 120, 1, 121),
        rs(26, 9, 43, 4, 44),
        rs(28, 17, 22, 1, 23),
        rs(28, 2, 14, 19, 15),
    ],
    // V19
    [
        rs(28, 3, 113, 4, 114),
        rs(26, 3, 44, 11, 45),
        rs(26, 17, 21, 4, 22),
        rs(26, 9, 13, 16, 14),
    ],
    // V20
    [
        rs(28, 3, 107, 5, 108),
        rs(26, 3, 41, 13, 42),
        rs(30, 15, 24, 5, 25),
        rs(28, 15, 15, 10, 16),
    ],
    // V21
    [
        rs(28, 4, 116, 4, 117),
        rs(26, 17, 42, 0, 0),
        rs(28, 17, 22, 6, 23),
        rs(30, 19, 16, 6, 17),
    ],
    // V22
    [
        rs(28, 2, 111, 7, 112),
        rs(28, 17, 46, 0, 0),
        rs(30, 7, 24, 16, 25),
        rs(24, 34, 13, 0, 0),
    ],
    // V23
    [
        rs(30, 4, 121, 5, 122),
        rs(28, 4, 47, 14, 48),
        rs(30, 11, 24, 14, 25),
        rs(30, 16, 15, 14, 16),
    ],
    // V24
    [
        rs(30, 6, 117, 4, 118),
        rs(28, 6, 45, 14, 46),
        rs(30, 11, 24, 16, 25),
        rs(30, 30, 16, 2, 17),
    ],
    // V25
    [
        rs(26, 8, 106, 4, 107),
        rs(28, 8, 47, 13, 48),
        rs(30, 7, 24, 22, 25),
        rs(30, 22, 15, 13, 16),
    ],
    // V26
    [
        rs(28, 10, 114, 2, 115),
        rs(28, 19, 46, 4, 47),
        rs(28, 28, 22, 6, 23),
        rs(30, 33, 16, 4, 17),
    ],
    // V27
    [
        rs(30, 8, 122, 4, 123),
        rs(28, 22, 45, 3, 46),
        rs(30, 8, 23, 26, 24),
        rs(30, 12, 15, 28, 16),
    ],
    // V28
    [
        rs(30, 3, 117, 10, 118),
        rs(28, 3, 45, 23, 46),
        rs(30, 4, 24, 31, 25),
        rs(30, 11, 15, 31, 16),
    ],
    // V29
    [
        rs(30, 7, 116, 7, 117),
        rs(28, 21, 45, 7, 46),
        rs(30, 1, 23, 37, 24),
        rs(30, 19, 15, 26, 16),
    ],
    // V30
    [
        rs(30, 5, 115, 10, 116),
        rs(28, 19, 47, 10, 48),
        rs(30, 15, 24, 25, 25),
        rs(30, 23, 15, 25, 16),
    ],
    // V31
    [
        rs(30, 13, 115, 3, 116),
        rs(28, 2, 46, 29, 47),
        rs(30, 42, 24, 1, 25),
        rs(30, 23, 15, 28, 16),
    ],
    // V32
    [
        rs(30, 17, 115, 0, 0),
        rs(28, 10, 46, 23, 47),
        rs(30, 10, 24, 35, 25),
        rs(30, 19, 15, 35, 16),
    ],
    // V33
    [
        rs(30, 17, 115, 1, 116),
        rs(28, 14, 46, 21, 47),
        rs(30, 29, 24, 19, 25),
        rs(30, 11, 15, 46, 16),
    ],
    // V34
    [
        rs(30, 13, 115, 6, 116),
        rs(28, 14, 46, 23, 47),
        rs(30, 44, 24, 7, 25),
        rs(30, 59, 16, 1, 17),
    ],
    // V35
    [
        rs(30, 12, 121, 7, 122),
        rs(28, 12, 47, 26, 48),
        rs(30, 39, 24, 14, 25),
        rs(30, 22, 15, 41, 16),
    ],
    // V36
    [
        rs(30, 6, 121, 14, 122),
        rs(28, 6, 47, 34, 48),
        rs(30, 46, 24, 10, 25),
        rs(30, 2, 15, 64, 16),
    ],
    // V37
    [
        rs(30, 17, 122, 4, 123),
        rs(28, 29, 46, 14, 47),
        rs(30, 49, 24, 10, 25),
        rs(30, 24, 15, 46, 16),
    ],
    // V38
    [
        rs(30, 4, 122, 18, 123),
        rs(28, 13, 46, 32, 47),
        rs(30, 48, 24, 14, 25),
        rs(30, 42, 15, 32, 16),
    ],
    // V39
    [
        rs(30, 20, 117, 4, 118),
        rs(28, 40, 47, 7, 48),
        rs(30, 43, 24, 22, 25),
        rs(30, 10, 15, 67, 16),
    ],
    // V40
    [
        rs(30, 19, 118, 6, 119),
        rs(28, 18, 47, 31, 48),
        rs(30, 34, 24, 34, 25),
        rs(30, 20, 15, 61, 16),
    ],
];

/// ISO/IEC 18004 Table E.1: alignment pattern center coordinates for versions `1..=40`.
const ALIGNMENT_COORDS: [&[usize]; 40] = [
    &[],
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
    &[6, 28, 50],
    &[6, 30, 54],
    &[6, 32, 58],
    &[6, 34, 62],
    &[6, 26, 46, 66],
    &[6, 26, 48, 70],
    &[6, 26, 50, 74],
    &[6, 30, 54, 78],
    &[6, 30, 56, 82],
    &[6, 30, 58, 86],
    &[6, 34, 62, 90],
    &[6, 28, 50, 72, 94],
    &[6, 26, 50, 74, 98],
    &[6, 30, 54, 78, 102],
    &[6, 28, 54, 80, 106],
    &[6, 32, 58, 84, 110],
    &[6, 30, 58, 86, 114],
    &[6, 34, 62, 90, 118],
    &[6, 26, 50, 74, 98, 122],
    &[6, 30, 54, 78, 102, 126],
    &[6, 26, 52, 78, 104, 130],
    &[6, 30, 56, 82, 108, 134],
    &[6, 34, 60, 86, 112, 138],
    &[6, 30, 58, 86, 114, 142],
    &[6, 34, 62, 90, 118, 146],
    &[6, 30, 54, 78, 102, 126, 150],
    &[6, 24, 50, 76, 102, 128, 154],
    &[6, 28, 54, 80, 106, 132, 158],
    &[6, 32, 58, 84, 110, 136, 162],
    &[6, 26, 54, 82, 110, 138, 166],
    &[6, 30, 58, 86, 114, 142, 170],
];

fn byte_mode_char_count_bits(version: u8) -> usize {
    if version <= 9 { 8 } else { 16 }
}

fn byte_mode_capacity_bytes(version: u8, ec_level: EcLevel) -> usize {
    let total_data_bits =
        RS_SPECS[(version - 1) as usize][ec_level.table_index()].total_data_cw() * 8;
    let header_bits = 4 + byte_mode_char_count_bits(version);
    total_data_bits.saturating_sub(header_bits) / 8
}

fn select_version(payload_len: usize, ec_level: EcLevel) -> Result<u8, QrError> {
    for v in MIN_QR_VERSION..=MAX_QR_VERSION {
        if payload_len <= byte_mode_capacity_bytes(v, ec_level) {
            return Ok(v);
        }
    }
    Err(QrError::PayloadTooLarge {
        len: payload_len,
        max_bytes: byte_mode_capacity_bytes(MAX_QR_VERSION, ec_level),
    })
}

// -----------------------------------------------------------------------------
// Bit Buffer & Byte-Mode Data Codewords
// -----------------------------------------------------------------------------

struct BitBuf {
    bits: Vec<bool>,
}

impl BitBuf {
    fn with_capacity(cap: usize) -> Self {
        Self {
            bits: Vec::with_capacity(cap),
        }
    }

    fn push_bits(&mut self, value: u32, bit_len: usize) {
        for shift in (0..bit_len).rev() {
            self.bits.push(((value >> shift) & 1) != 0);
        }
    }
}

fn encode_byte_mode_data_codewords(data: &[u8], version: u8, spec: RsBlockSpec) -> Vec<u8> {
    let total_data_cw = spec.total_data_cw();
    let total_data_bits = total_data_cw * 8;
    let mut buf = BitBuf::with_capacity(total_data_bits);

    // Byte mode indicator: 0100
    buf.push_bits(0b0100, 4);
    // Character count indicator (8 bits for V1..=9, 16 bits for V10..=40)
    buf.push_bits(data.len() as u32, byte_mode_char_count_bits(version));
    // Raw payload bytes
    for &b in data {
        buf.push_bits(u32::from(b), 8);
    }
    // Terminator (up to 4 zero bits)
    let term_bits = 4usize.min(total_data_bits.saturating_sub(buf.bits.len()));
    buf.push_bits(0, term_bits);
    // Pad to byte boundary
    while !buf.bits.len().is_multiple_of(8) {
        buf.bits.push(false);
    }

    let mut codewords = Vec::with_capacity(total_data_cw);
    for chunk in buf.bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }

    // Pad with alternating 0xEC, 0x11 codewords.
    let mut pad_toggle = false;
    while codewords.len() < total_data_cw {
        codewords.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
    codewords
}

// -----------------------------------------------------------------------------
// GF(256) Arithmetic & Reed-Solomon Error Correction (primitive poly 0x11d)
// -----------------------------------------------------------------------------

const GF_PRIM_POLY: u16 = 0x11d;

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= (GF_PRIM_POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    p
}

/// Build the Reed-Solomon generator polynomial of degree `degree`:
/// `prod_{i=0}^{degree-1} (x - alpha^i)` with leading coefficient `1` omitted.
fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_compute_ec(data: &[u8], ec_len: usize, gen_poly: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.copy_within(1.., 0);
        rem[ec_len - 1] = 0;
        for j in 0..ec_len {
            rem[j] ^= gf_mul(gen_poly[j], factor);
        }
    }
    rem
}

fn build_interleaved_codewords(data_cw: &[u8], spec: RsBlockSpec) -> Vec<u8> {
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let gen_poly = rs_generator_poly(spec.ec_cw_per_block);

    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);

    let mut offset = 0;
    for _ in 0..spec.g1_blocks {
        let block = &data_cw[offset..offset + spec.g1_data_cw];
        offset += spec.g1_data_cw;
        ec_blocks.push(rs_compute_ec(block, spec.ec_cw_per_block, &gen_poly));
        data_blocks.push(block);
    }
    for _ in 0..spec.g2_blocks {
        let block = &data_cw[offset..offset + spec.g2_data_cw];
        offset += spec.g2_data_cw;
        ec_blocks.push(rs_compute_ec(block, spec.ec_cw_per_block, &gen_poly));
        data_blocks.push(block);
    }
    debug_assert_eq!(offset, data_cw.len());

    let max_data_len = spec.g1_data_cw.max(spec.g2_data_cw);
    let total_cw = data_cw.len() + total_blocks * spec.ec_cw_per_block;
    let mut out = Vec::with_capacity(total_cw);

    // Interleave data codewords across all blocks.
    for i in 0..max_data_len {
        for block in &data_blocks {
            if i < block.len() {
                out.push(block[i]);
            }
        }
    }
    // Interleave EC codewords across all blocks.
    for i in 0..spec.ec_cw_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

// -----------------------------------------------------------------------------
// Function Patterns, BCH Format/Version Info, Data Placement, Masks & Penalty
// -----------------------------------------------------------------------------

struct MatrixBuilder {
    version: u8,
    size: usize,
    modules: Vec<bool>,
    is_function: Vec<bool>,
}

impl MatrixBuilder {
    fn new(version: u8) -> Self {
        let size = 4 * usize::from(version) + 17;
        Self {
            version,
            size,
            modules: vec![false; size * size],
            is_function: vec![false; size * size],
        }
    }

    fn set_fn(&mut self, x: usize, y: usize, dark: bool) {
        let idx = y * self.size + x;
        self.modules[idx] = dark;
        self.is_function[idx] = true;
    }

    fn draw_function_patterns(&mut self) {
        let size = self.size;

        // 1. Timing patterns (row 6 and col 6).
        for i in 0..size {
            let dark = i % 2 == 0;
            self.set_fn(6, i, dark);
            self.set_fn(i, 6, dark);
        }

        // 2. Three 7x7 finder patterns + 1-module white separators.
        self.draw_finder(0, 0);
        self.draw_finder(size - 7, 0);
        self.draw_finder(0, size - 7);

        // 3. Alignment patterns (versions >= 2).
        let coords = ALIGNMENT_COORDS[(self.version - 1) as usize];
        for &cy in coords {
            for &cx in coords {
                let overlaps_finder = (cx == 6 && cy == 6)
                    || (cx == 6 && cy == size - 7)
                    || (cx == size - 7 && cy == 6);
                if !overlaps_finder {
                    self.draw_alignment(cx, cy);
                }
            }
        }

        // 4. Reserve format information modules + dark module at (x=8, y=4*V+9).
        self.draw_format_bits(0);

        // 5. Version information (versions >= 7).
        if self.version >= 7 {
            self.draw_version_bits();
        }
    }

    fn draw_finder(&mut self, origin_x: usize, origin_y: usize) {
        let size = self.size as isize;
        for dy in -1isize..=7 {
            for dx in -1isize..=7 {
                let x = origin_x as isize + dx;
                let y = origin_y as isize + dy;
                if x < 0 || y < 0 || x >= size || y >= size {
                    continue;
                }
                let dark = if !(0..=6).contains(&dx) || !(0..=6).contains(&dy) {
                    false // separator
                } else {
                    let dist = (dx - 3).abs().max((dy - 3).abs());
                    dist != 2
                };
                self.set_fn(x as usize, y as usize, dark);
            }
        }
    }

    fn draw_alignment(&mut self, cx: usize, cy: usize) {
        for dy in -2isize..=2 {
            for dx in -2isize..=2 {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 1;
                self.set_fn(
                    (cx as isize + dx) as usize,
                    (cy as isize + dy) as usize,
                    dark,
                );
            }
        }
    }

    fn draw_format_bits(&mut self, format_bits: u16) {
        let size = self.size;
        // Copy 1: around top-left finder.
        // Bits 14..=9 along row 8, cols 0..=5; bit 8 at (7,8); bit 7 at (8,8); bit 6 at (8,7);
        // bits 5..=0 along col 8, rows 5 down to 0.
        let coords1: [(usize, usize); 15] = [
            (0, 8),
            (1, 8),
            (2, 8),
            (3, 8),
            (4, 8),
            (5, 8),
            (7, 8),
            (8, 8),
            (8, 7),
            (8, 5),
            (8, 4),
            (8, 3),
            (8, 2),
            (8, 1),
            (8, 0),
        ];
        for (i, &(x, y)) in coords1.iter().enumerate() {
            let bit = ((format_bits >> (14 - i)) & 1) != 0;
            self.set_fn(x, y, bit);
        }

        // Copy 2: bits 14..=8 along col 8 from bottom (size-1 down to size-7);
        // bits 7..=0 along row 8 from size-8 to size-1.
        for i in 0..7 {
            let bit = ((format_bits >> (14 - i)) & 1) != 0;
            self.set_fn(8, size - 1 - i, bit);
        }
        for i in 0..8 {
            let bit = ((format_bits >> (7 - i)) & 1) != 0;
            self.set_fn(size - 8 + i, 8, bit);
        }

        // Fixed dark module at (x = 8, y = 4*V + 9 = size - 8).
        self.set_fn(8, size - 8, true);
    }

    fn draw_version_bits(&mut self) {
        let bits = compute_version_info_bits(self.version);
        let size = self.size;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            self.set_fn(b, a, dark); // bottom-left block
            self.set_fn(a, b, dark); // top-right block
        }
    }

    fn place_codewords(&mut self, codewords: &[u8]) {
        let size = self.size;
        let total_bits = codewords.len() * 8;
        let mut bit_idx = 0usize;
        let mut upward = true;
        let mut right_x = size as isize - 1;

        while right_x >= 1 {
            if right_x == 6 {
                right_x -= 1; // Skip vertical timing column 6.
            }
            for step in 0..size {
                let y = if upward { size - 1 - step } else { step };
                for dx in 0..2 {
                    let x = (right_x - dx) as usize;
                    let idx = y * size + x;
                    if !self.is_function[idx] {
                        let dark = if bit_idx < total_bits {
                            let cw = codewords[bit_idx / 8];
                            let shift = 7 - (bit_idx % 8);
                            bit_idx += 1;
                            ((cw >> shift) & 1) != 0
                        } else {
                            false // Remainder bits are 0 per ISO/IEC 18004.
                        };
                        self.modules[idx] = dark;
                    }
                }
            }
            upward = !upward;
            right_x -= 2;
        }
        debug_assert_eq!(bit_idx, total_bits);
    }
}

/// Compute 15-bit BCH(15,5) format info XORed with `0x5412`.
pub(crate) fn compute_format_info_bits(ec_level: EcLevel, mask: u8) -> u16 {
    let data = (ec_level.format_bits() << 3) | u16::from(mask & 0b111);
    let mut rem = data << 10;
    for shift in (0..5).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

/// Compute 18-bit BCH(18,6) version info for versions `7..=40`.
pub(crate) fn compute_version_info_bits(version: u8) -> u32 {
    let data = u32::from(version);
    let mut rem = data << 12;
    for shift in (0..6).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    (data << 12) | rem
}

fn mask_condition(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (y + x).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (y + x).is_multiple_of(3),
        4 => ((y / 2) + (x / 3)).is_multiple_of(2),
        5 => ((y * x) % 2) + ((y * x) % 3) == 0,
        6 => (((y * x) % 2) + ((y * x) % 3)).is_multiple_of(2),
        7 => (((y + x) % 2) + ((y * x) % 3)).is_multiple_of(2),
        _ => unreachable!("QR mask must be 0..=7"),
    }
}

fn apply_mask(base: &[bool], is_function: &[bool], size: usize, mask: u8) -> Vec<bool> {
    let mut out = base.to_vec();
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if !is_function[idx] && mask_condition(mask, x, y) {
                out[idx] = !out[idx];
            }
        }
    }
    out
}

/// Standard ISO/IEC 18004 §7.8.3.1 penalty score (`N1 + N2 + N3 + N4`).
fn evaluate_penalty(modules: &[bool], size: usize) -> usize {
    let at = |x: usize, y: usize| modules[y * size + x];
    let mut penalty = 0usize;

    // N1: Adjacent modules in row/column in same color (>= 5 -> 3 + run - 5).
    for y in 0..size {
        let mut run_color = at(0, y);
        let mut run_len = 1usize;
        for x in 1..size {
            let c = at(x, y);
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }
    for x in 0..size {
        let mut run_color = at(x, 0);
        let mut run_len = 1usize;
        for y in 1..size {
            let c = at(x, y);
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }

    // N2: 2x2 blocks of modules in same color (3 points each).
    for y in 0..(size - 1) {
        for x in 0..(size - 1) {
            let c = at(x, y);
            if c == at(x + 1, y) && c == at(x, y + 1) && c == at(x + 1, y + 1) {
                penalty += 3;
            }
        }
    }

    // N3: 1:1:3:1:1 finder-like pattern with 4 light modules on either side (40 points).
    const PAT_A: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const PAT_B: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    if size >= 11 {
        for y in 0..size {
            for x in 0..=(size - 11) {
                let mut match_a = true;
                let mut match_b = true;
                for k in 0..11 {
                    let c = at(x + k, y);
                    if c != PAT_A[k] {
                        match_a = false;
                    }
                    if c != PAT_B[k] {
                        match_b = false;
                    }
                    if !match_a && !match_b {
                        break;
                    }
                }
                if match_a {
                    penalty += 40;
                }
                if match_b {
                    penalty += 40;
                }
            }
        }
        for x in 0..size {
            for y in 0..=(size - 11) {
                let mut match_a = true;
                let mut match_b = true;
                for k in 0..11 {
                    let c = at(x, y + k);
                    if c != PAT_A[k] {
                        match_a = false;
                    }
                    if c != PAT_B[k] {
                        match_b = false;
                    }
                    if !match_a && !match_b {
                        break;
                    }
                }
                if match_a {
                    penalty += 40;
                }
                if match_b {
                    penalty += 40;
                }
            }
        }
    }

    // N4: Proportion of dark modules deviation from 50%.
    let dark = modules.iter().filter(|&&m| m).count();
    let total = size * size;
    // floor(|dark * 100 / total - 50| / 5) * 10 == |20 * dark - 10 * total| / total * 10
    let diff = (dark * 20).abs_diff(total * 10);
    let k = diff / total;
    penalty += k * 10;

    penalty
}

fn encode_version(data: &[u8], version: u8, ec_level: EcLevel) -> QrCode {
    let spec = RS_SPECS[(version - 1) as usize][ec_level.table_index()];
    let data_cw = encode_byte_mode_data_codewords(data, version, spec);
    let interleaved = build_interleaved_codewords(&data_cw, spec);

    let mut builder = MatrixBuilder::new(version);
    builder.draw_function_patterns();
    builder.place_codewords(&interleaved);

    let size = builder.size;
    let mut best_mask = 0u8;
    let mut best_penalty = usize::MAX;
    let mut best_modules = Vec::new();

    for mask in 0..8u8 {
        let format_bits = compute_format_info_bits(ec_level, mask);
        builder.draw_format_bits(format_bits);
        let candidate = apply_mask(&builder.modules, &builder.is_function, size, mask);
        let score = evaluate_penalty(&candidate, size);
        if score < best_penalty {
            best_penalty = score;
            best_mask = mask;
            best_modules = candidate;
        }
    }

    QrCode {
        version,
        ec_level,
        mask: best_mask,
        size,
        modules: best_modules,
    }
}

// -----------------------------------------------------------------------------
// Mandatory Independent Structural & Data Round-Trip Verification Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn gf_pow(base: u8, exp: usize) -> u8 {
        let mut res = 1u8;
        for _ in 0..exp {
            res = gf_mul(res, base);
        }
        res
    }

    fn eval_poly_gf(coeffs: &[u8], x: u8) -> u8 {
        let mut acc = 0u8;
        for &c in coeffs {
            acc = gf_mul(acc, x) ^ c;
        }
        acc
    }

    /// Independent ISO/IEC 18004 structural + BCH + RS-syndrome + Byte-mode decoder.
    fn decode_and_verify_strict(qr: &QrCode) -> Vec<u8> {
        let size = qr.size();
        assert!(size >= 21 && (size - 17).is_multiple_of(4));
        let version = ((size - 17) / 4) as u8;
        assert_eq!(version, qr.version());

        // 1. Verify all 3 finder patterns + separators.
        for (ox, oy) in [(0usize, 0usize), (size - 7, 0), (0, size - 7)] {
            for dy in -1isize..=7 {
                for dx in -1isize..=7 {
                    let x = ox as isize + dx;
                    let y = oy as isize + dy;
                    if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                        continue;
                    }
                    let expected = if !(0..=6).contains(&dx) || !(0..=6).contains(&dy) {
                        false
                    } else {
                        (dx - 3).abs().max((dy - 3).abs()) != 2
                    };
                    assert_eq!(
                        qr.module(x as usize, y as usize),
                        expected,
                        "finder mismatch at ({x},{y}) for V{version}"
                    );
                }
            }
        }

        // 2. Verify timing patterns (row 6 and col 6 between finders).
        for i in 8..(size - 8) {
            let expected = i % 2 == 0;
            assert_eq!(
                qr.module(i, 6),
                expected,
                "horizontal timing mismatch at x={i}"
            );
            assert_eq!(
                qr.module(6, i),
                expected,
                "vertical timing mismatch at y={i}"
            );
        }

        // 3. Verify dark module at (x=8, y=4*V+9).
        assert!(
            qr.module(8, 4 * usize::from(version) + 9),
            "dark module must be set at (8, 4*V+9)"
        );

        // 4. Verify alignment patterns.
        let coords = ALIGNMENT_COORDS[(version - 1) as usize];
        for &cy in coords {
            for &cx in coords {
                let overlaps = (cx == 6 && cy == 6)
                    || (cx == 6 && cy == size - 7)
                    || (cx == size - 7 && cy == 6);
                if overlaps {
                    continue;
                }
                for dy in -2isize..=2 {
                    for dx in -2isize..=2 {
                        let expected = dx.abs().max(dy.abs()) != 1;
                        assert_eq!(
                            qr.module((cx as isize + dx) as usize, (cy as isize + dy) as usize),
                            expected,
                            "alignment pattern mismatch around ({cx},{cy})"
                        );
                    }
                }
            }
        }

        // 5. Decode and verify BOTH copies of 15-bit BCH(15,5) format info.
        let coords1: [(usize, usize); 15] = [
            (0, 8),
            (1, 8),
            (2, 8),
            (3, 8),
            (4, 8),
            (5, 8),
            (7, 8),
            (8, 8),
            (8, 7),
            (8, 5),
            (8, 4),
            (8, 3),
            (8, 2),
            (8, 1),
            (8, 0),
        ];
        let mut fmt1 = 0u16;
        for &(x, y) in &coords1 {
            fmt1 = (fmt1 << 1) | u16::from(qr.module(x, y));
        }
        let mut fmt2 = 0u16;
        for i in 0..7 {
            fmt2 = (fmt2 << 1) | u16::from(qr.module(8, size - 1 - i));
        }
        for i in 0..8 {
            fmt2 = (fmt2 << 1) | u16::from(qr.module(size - 8 + i, 8));
        }
        assert_eq!(fmt1, fmt2, "format info copies 1 and 2 must match");
        let unmasked_fmt = fmt1 ^ 0x5412;
        // Verify BCH(15,5) remainder mod 0x537 is ZERO.
        let mut rem = unmasked_fmt;
        for shift in (0..5).rev() {
            if (rem & (1 << (shift + 10))) != 0 {
                rem ^= 0x537 << shift;
            }
        }
        assert_eq!(rem, 0, "format info BCH(15,5) syndrome must be 0");

        let data5 = unmasked_fmt >> 10;
        let ec_bits = (data5 >> 3) & 0b11;
        let decoded_mask = (data5 & 0b111) as u8;
        let decoded_ec = match ec_bits {
            0b01 => EcLevel::L,
            0b00 => EcLevel::M,
            0b11 => EcLevel::Q,
            0b10 => EcLevel::H,
            _ => unreachable!(),
        };
        assert_eq!(decoded_ec, qr.ec_level());
        assert_eq!(decoded_mask, qr.mask());

        // 6. Decode and verify BOTH copies of 18-bit BCH(18,6) version info (V >= 7).
        if version >= 7 {
            let mut ver_bl = 0u32;
            let mut ver_tr = 0u32;
            for i in 0..18 {
                let a = size - 11 + (i % 3);
                let b = i / 3;
                if qr.module(b, a) {
                    ver_bl |= 1 << i;
                }
                if qr.module(a, b) {
                    ver_tr |= 1 << i;
                }
            }
            assert_eq!(ver_bl, ver_tr, "version info blocks must match");
            let mut vrem = ver_bl;
            for shift in (0..6).rev() {
                if (vrem & (1 << (shift + 12))) != 0 {
                    vrem ^= 0x1F25 << shift;
                }
            }
            assert_eq!(vrem, 0, "version info BCH(18,6) syndrome must be 0");
            assert_eq!((ver_bl >> 12) as u8, version);
        }

        // 7. Build function-pattern mask, unmask matrix, and read zig-zag codewords.
        let mut fn_builder = MatrixBuilder::new(version);
        fn_builder.draw_function_patterns();

        let spec = RS_SPECS[(version - 1) as usize][decoded_ec.table_index()];
        let total_blocks = spec.g1_blocks + spec.g2_blocks;
        let total_cw = spec.total_data_cw() + total_blocks * spec.ec_cw_per_block;

        let mut raw_bits = Vec::with_capacity(total_cw * 8);
        let mut upward = true;
        let mut right_x = size as isize - 1;
        while right_x >= 1 {
            if right_x == 6 {
                right_x -= 1;
            }
            for step in 0..size {
                let y = if upward { size - 1 - step } else { step };
                for dx in 0..2 {
                    let x = (right_x - dx) as usize;
                    let idx = y * size + x;
                    if !fn_builder.is_function[idx] {
                        let mut bit = qr.module(x, y);
                        if mask_condition(decoded_mask, x, y) {
                            bit = !bit;
                        }
                        raw_bits.push(bit);
                    }
                }
            }
            upward = !upward;
            right_x -= 2;
        }
        assert!(raw_bits.len() >= total_cw * 8);
        // Verify remainder bits are all 0.
        for &rem_bit in &raw_bits[total_cw * 8..] {
            assert!(!rem_bit, "remainder bits must be 0");
        }

        let mut interleaved = Vec::with_capacity(total_cw);
        for chunk in raw_bits[..total_cw * 8].as_chunks::<8>().0 {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | u8::from(bit);
            }
            interleaved.push(b);
        }

        // 8. De-interleave RS blocks and verify EVERY block has ZERO syndrome for all roots.
        let mut data_blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
        for _ in 0..spec.g1_blocks {
            data_blocks.push(Vec::with_capacity(spec.g1_data_cw));
        }
        for _ in 0..spec.g2_blocks {
            data_blocks.push(Vec::with_capacity(spec.g2_data_cw));
        }
        let mut ec_blocks: Vec<Vec<u8>> = (0..total_blocks)
            .map(|_| Vec::with_capacity(spec.ec_cw_per_block))
            .collect();

        let mut cursor = 0usize;
        let max_d = spec.g1_data_cw.max(spec.g2_data_cw);
        for i in 0..max_d {
            for (b_idx, block) in data_blocks.iter_mut().enumerate() {
                let target_len = if b_idx < spec.g1_blocks {
                    spec.g1_data_cw
                } else {
                    spec.g2_data_cw
                };
                if i < target_len {
                    block.push(interleaved[cursor]);
                    cursor += 1;
                }
            }
        }
        for _ in 0..spec.ec_cw_per_block {
            for ec in &mut ec_blocks {
                ec.push(interleaved[cursor]);
                cursor += 1;
            }
        }
        assert_eq!(cursor, total_cw);

        let mut full_data_cw = Vec::with_capacity(spec.total_data_cw());
        for (b_idx, (d_blk, e_blk)) in data_blocks.iter().zip(ec_blocks.iter()).enumerate() {
            let mut codeword_poly = Vec::with_capacity(d_blk.len() + e_blk.len());
            codeword_poly.extend_from_slice(d_blk);
            codeword_poly.extend_from_slice(e_blk);
            for j in 0..spec.ec_cw_per_block {
                let root = gf_pow(2, j);
                let syndrome = eval_poly_gf(&codeword_poly, root);
                assert_eq!(
                    syndrome, 0,
                    "RS block {b_idx} syndrome S_{j} must be 0 (V{version}-{decoded_ec:?})"
                );
            }
            full_data_cw.extend_from_slice(d_blk);
        }

        // 9. Decode Byte-mode bit stream.
        let mut bits = Vec::with_capacity(full_data_cw.len() * 8);
        for byte in full_data_cw {
            for shift in (0..8).rev() {
                bits.push(((byte >> shift) & 1) != 0);
            }
        }
        let read_u32 = |pos: &mut usize, n: usize| -> u32 {
            let mut v = 0u32;
            for _ in 0..n {
                v = (v << 1) | u32::from(bits[*pos]);
                *pos += 1;
            }
            v
        };
        let mut pos = 0usize;
        let mode = read_u32(&mut pos, 4);
        assert_eq!(mode, 0b0100, "expected Byte mode indicator 0100");
        let len = read_u32(&mut pos, byte_mode_char_count_bits(version)) as usize;
        let mut payload = Vec::with_capacity(len);
        for _ in 0..len {
            payload.push(read_u32(&mut pos, 8) as u8);
        }
        payload
    }

    #[test]
    fn qr_round_trip_short_medium_and_long_payloads_all_ec_levels() {
        let short_samples = ["", "HELLO", "https://example.com"];
        for s in short_samples {
            for ec in [EcLevel::L, EcLevel::M, EcLevel::Q, EcLevel::H] {
                let qr = QrCode::encode_str(s, ec).expect("encode short");
                let decoded = decode_and_verify_strict(&qr);
                assert_eq!(
                    decoded,
                    s.as_bytes(),
                    "round-trip failed for '{s}' ({ec:?})"
                );
            }
        }

        // Realistic epsilon-pair://v3# URI (180..280 bytes -> V7..V12, tests BCH version info!)
        let v3_uri = format!(
            "epsilon-pair://v3#{}",
            "eyJ2IjozLCJob3N0X3BlZXJfaWQiOiI".repeat(7)
        );
        for ec in [EcLevel::L, EcLevel::M, EcLevel::Q, EcLevel::H] {
            let qr = QrCode::encode_str(&v3_uri, ec).expect("encode v3 URI");
            assert!(
                qr.version() >= 7,
                "v3 URI should exercise V >= 7 version info"
            );
            let decoded = decode_and_verify_strict(&qr);
            assert_eq!(decoded, v3_uri.as_bytes());
        }

        // Longer epsilon-pair://v2# URI (300..650 bytes -> V11..V20+, tests 16-bit char count & multi-group RS!)
        for repeat in [12usize, 18, 25, 45] {
            let v2_uri = format!("epsilon-pair://v2#{}", "AbCdEf0123456789-_".repeat(repeat));
            let qr = QrCode::encode_auto(v2_uri.as_bytes()).expect("encode v2 URI");
            assert!(
                qr.version() >= 10,
                "v2 URI should exercise 16-bit count indicator"
            );
            let decoded = decode_and_verify_strict(&qr);
            assert_eq!(decoded, v2_uri.as_bytes());
        }
    }

    #[test]
    fn qr_round_trip_exercises_versions_1_through_20() {
        let target_sizes = [
            10usize, 25, 40, 60, 80, 100, 120, 150, 175, 210, 250, 285, 330, 360, 410, 445, 500,
            555, 620, 660,
        ];
        let mut seen_versions = alloc::collections::BTreeSet::new();
        for len in target_sizes {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) % 256) as u8).collect();
            let qr = QrCode::encode_bytes(&payload, EcLevel::M).expect("encode");
            seen_versions.insert(qr.version());
            let decoded = decode_and_verify_strict(&qr);
            assert_eq!(decoded, payload);
        }
        assert!(
            seen_versions.len() >= 15,
            "expected broad version coverage across V1..=V20, got {seen_versions:?}"
        );
    }

    #[test]
    fn qr_svg_and_terminal_renderers_are_csp_safe_and_quiet_zoned() {
        let qr = QrCode::encode_str("epsilon-pair://v3#test-payload", EcLevel::M).expect("encode");
        let svg = qr.to_svg(DEFAULT_QR_QUIET_ZONE);
        assert!(svg.starts_with("<svg class=\"eps-pair-qr\""));
        assert!(svg.ends_with("</svg>"));
        assert!(!svg.contains("style="), "SVG must have zero inline styles");
        assert!(!svg.contains("<script"), "SVG must have zero scripts");
        let expected_dim = qr.size() + DEFAULT_QR_QUIET_ZONE * 2;
        assert!(svg.contains(&format!("viewBox=\"0 0 {expected_dim} {expected_dim}\"")));

        let term = qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE);
        let lines: Vec<&str> = term.lines().collect();
        let expected_lines = expected_dim.div_ceil(2);
        assert_eq!(lines.len(), expected_lines);
        for line in &lines {
            assert_eq!(line.chars().count(), expected_dim);
            assert!(line.chars().all(|c| matches!(c, '█' | '▀' | '▄' | ' ')));
        }
        // Top quiet zone (first 2 half-block rows = 4 module rows) must be solid border.
        assert!(lines[0].chars().all(|c| c == '█'));
        assert!(lines[1].chars().all(|c| c == '█'));
    }

    #[test]
    fn qr_rejects_oversized_payload_fail_closed() {
        let huge = vec![b'x'; 4000];
        let err = QrCode::encode_bytes(&huge, EcLevel::L).unwrap_err();
        assert!(matches!(err, QrError::PayloadTooLarge { len: 4000, .. }));
    }
}
