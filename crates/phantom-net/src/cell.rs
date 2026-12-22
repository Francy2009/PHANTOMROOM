//! Universal PHANTOMROOM wire cell.
//!
//! Every frame on the authenticated Tor stream is exactly 4096 bytes:
//!
//! ```text
//! | nonce (24) | ciphertext (4056) | Poly1305 tag (16) |
//!                          |
//!                          +-- cell_type (1)
//!                              payload_len LE (2)
//!                              stream_id LE (4)
//!                              data + zero padding (4049)
//! ```
//!
//! `24 + 4056 + 16 = 4096`.

use crate::NetError;

/// Exact on-wire cell length.
pub const CELL_WIRE_LEN: usize = 4096;

/// XChaCha20-Poly1305 nonce length.
pub const CELL_NONCE_LEN: usize = 24;

/// Poly1305 tag length.
pub const CELL_TAG_LEN: usize = 16;

/// Ciphertext length, header included.
pub const CELL_CIPHERTEXT_LEN: usize = CELL_WIRE_LEN - CELL_NONCE_LEN - CELL_TAG_LEN;

/// Plaintext header length.
pub const CELL_HEADER_LEN: usize = 7;

/// Maximum data bytes in one cell.
pub const CELL_DATA_LEN: usize = CELL_CIPHERTEXT_LEN - CELL_HEADER_LEN;

/// Cell discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CellType {
    /// Cryptographic noise, discarded after the ratchet.
    Chaff = 0x00,
    /// Human confirmation of the six-emoji SAS.
    SasConfirm = 0x01,
    /// Ephemeral UTF-8 chat message.
    ChatMsg = 0x02,
    /// X25519 pk (32) + ML-KEM-768 ek (1184) = 1216 bytes.
    RatchetKemInit = 0x03,
    /// X25519 pk (32) + ML-KEM-768 ct (1088) = 1120 bytes.
    RatchetKemResp = 0x04,
    /// Every chat message up to this number (u64 LE) has been shown.
    ChatReceipt = 0x05,
    /// Sanitised file metadata + total BLAKE3 hash.
    FileOffer = 0x10,
    /// File transfer accepted.
    FileAccept = 0x11,
    /// File transfer rejected.
    FileReject = 0x12,
    /// Up to 4049 bytes of file payload.
    FileChunk = 0x13,
    /// File transfer complete.
    FileComplete = 0x14,
    /// Immediate room self-destruct signal.
    PanicWipe = 0xFF,
}

impl CellType {
    /// Returns the wire discriminant.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a wire discriminant.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Chaff),
            0x01 => Some(Self::SasConfirm),
            0x02 => Some(Self::ChatMsg),
            0x03 => Some(Self::RatchetKemInit),
            0x04 => Some(Self::RatchetKemResp),
            0x05 => Some(Self::ChatReceipt),
            0x10 => Some(Self::FileOffer),
            0x11 => Some(Self::FileAccept),
            0x12 => Some(Self::FileReject),
            0x13 => Some(Self::FileChunk),
            0x14 => Some(Self::FileComplete),
            0xFF => Some(Self::PanicWipe),
            _ => None,
        }
    }

    /// Priority used by the isochronous scheduler (higher wins).
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::PanicWipe => 255,
            Self::RatchetKemInit | Self::RatchetKemResp => 200,
            Self::SasConfirm => 180,
            Self::ChatMsg => 160,
            Self::ChatReceipt => 150,
            // Equal, so that they arrive in the order in which they were sent.
            Self::FileOffer | Self::FileAccept | Self::FileReject | Self::FileComplete => 120,
            Self::FileChunk => 100,
            Self::Chaff => 0,
        }
    }
}

/// A decoded cell body (before AEAD protection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    /// Cell discriminator.
    pub cell_type: CellType,
    /// Logical stream identifier.
    pub stream_id: u32,
    /// Payload bytes; never longer than [`CELL_DATA_LEN`].
    pub data: Vec<u8>,
}

impl Cell {
    /// Builds a cell, validating the payload capacity.
    pub fn new(cell_type: CellType, stream_id: u32, data: Vec<u8>) -> Result<Self, NetError> {
        if data.len() > CELL_DATA_LEN {
            return Err(NetError::CellPayloadTooLarge(data.len()));
        }
        Ok(Self {
            cell_type,
            stream_id,
            data,
        })
    }

    /// Serialises the fixed-size plaintext body (4056 bytes, zero padded).
    pub fn encode_plaintext(&self) -> Result<[u8; CELL_CIPHERTEXT_LEN], NetError> {
        if self.data.len() > CELL_DATA_LEN {
            return Err(NetError::CellPayloadTooLarge(self.data.len()));
        }
        let mut out = [0u8; CELL_CIPHERTEXT_LEN];
        out[0] = self.cell_type.as_u8();
        let len = u16::try_from(self.data.len())
            .map_err(|_| NetError::CellPayloadTooLarge(self.data.len()))?;
        out[1..3].copy_from_slice(&len.to_le_bytes());
        out[3..7].copy_from_slice(&self.stream_id.to_le_bytes());
        out[CELL_HEADER_LEN..CELL_HEADER_LEN + self.data.len()].copy_from_slice(&self.data);
        Ok(out)
    }

    /// Parses a fixed-size plaintext body.
    pub fn decode_plaintext(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() != CELL_CIPHERTEXT_LEN {
            return Err(NetError::CellInvalidLength {
                expected: CELL_CIPHERTEXT_LEN,
                got: bytes.len(),
            });
        }
        let cell_type = CellType::from_u8(bytes[0]).ok_or(NetError::UnknownCellType(bytes[0]))?;
        let payload_len = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        if payload_len > CELL_DATA_LEN {
            return Err(NetError::CellPayloadTooLarge(payload_len));
        }
        let stream_id = u32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        let data = bytes[CELL_HEADER_LEN..CELL_HEADER_LEN + payload_len].to_vec();
        Ok(Self {
            cell_type,
            stream_id,
            data,
        })
    }
}
