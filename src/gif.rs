//! Bounded pure-Rust `GIF89a` encoder for `gif_capture` sessions (`CS-15`, `CS-37`).
//!
//! Produces standard-compliant animated `GIF89a` binaries using a fixed 256-color RGB cube +
//! grayscale global palette and clear-code LZW bit packing (zero `unsafe`, zero panics, hard
//! pre-allocation dimension, frame-count, and output byte bounds).

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{
    error::RelayError,
    protocol::{GifFrameInput, MAX_GIF_BYTES, MAX_GIF_DIMENSION, MAX_GIF_FRAMES},
};

/// Decoded, validated GIF capture frame kept inside an active capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGifFrame {
    pub width: u16,
    pub height: u16,
    pub delay_cs: u16,
    pub caption: Option<String>,
    pub palette_indices: Vec<u8>,
}

/// Validate and quantize a single [`GifFrameInput`] into palette indices before storing it.
pub fn validate_and_quantize_frame(
    frame: &GifFrameInput,
    max_gif_bytes: usize,
) -> Result<ValidatedGifFrame, RelayError> {
    if frame.width == 0 || frame.height == 0 {
        return Err(RelayError::InvalidArgument(
            "GIF frame width and height must both be > 0".to_owned(),
        ));
    }
    if frame.width > MAX_GIF_DIMENSION || frame.height > MAX_GIF_DIMENSION {
        return Err(RelayError::LimitExceeded {
            resource: "gif_frame_dimension",
            limit: usize::from(MAX_GIF_DIMENSION),
        });
    }
    let pixel_count = usize::from(frame.width)
        .checked_mul(usize::from(frame.height))
        .ok_or(RelayError::LimitExceeded {
            resource: "gif_pixels",
            limit: max_gif_bytes,
        })?;
    let expected_rgb_bytes = pixel_count
        .checked_mul(3)
        .ok_or(RelayError::LimitExceeded {
            resource: "gif_rgb_bytes",
            limit: max_gif_bytes,
        })?;

    // Check raw base64 size before decoding so oversized inputs fail closed pre-allocation.
    let max_b64_len = expected_rgb_bytes
        .checked_div(3)
        .and_then(|triples| triples.checked_mul(4))
        .and_then(|len| len.checked_add(16))
        .unwrap_or(usize::MAX);
    if frame.rgb_base64.len() > max_b64_len {
        return Err(RelayError::LimitExceeded {
            resource: "gif_frame_base64",
            limit: max_b64_len,
        });
    }

    let rgb = STANDARD.decode(frame.rgb_base64.trim()).map_err(|error| {
        RelayError::InvalidArgument(format!("invalid base64 in GIF frame: {error}"))
    })?;
    if rgb.len() != expected_rgb_bytes {
        return Err(RelayError::InvalidArgument(format!(
            "GIF frame RGB byte count mismatch: expected {expected_rgb_bytes} bytes for {}x{}, got {}",
            frame.width,
            frame.height,
            rgb.len()
        )));
    }

    let mut indices = Vec::with_capacity(pixel_count);
    let (triples, _) = rgb.as_chunks::<3>();
    for &[red, green, blue] in triples {
        indices.push(rgb_to_palette_index(red, green, blue));
    }

    Ok(ValidatedGifFrame {
        width: frame.width,
        height: frame.height,
        delay_cs: frame.delay_cs.max(2),
        caption: frame.caption.clone(),
        palette_indices: indices,
    })
}

/// Encode validated frames into a standard `GIF89a` byte vector bounded by `max_bytes` (`CS-37`).
pub fn encode_gif89a(
    frames: &[ValidatedGifFrame],
    max_bytes: usize,
) -> Result<Vec<u8>, RelayError> {
    let effective_max = max_bytes.min(MAX_GIF_BYTES);
    let Some(first) = frames.first() else {
        return Err(RelayError::InvalidArgument(
            "cannot encode GIF with zero frames".to_owned(),
        ));
    };
    if frames.len() > MAX_GIF_FRAMES {
        return Err(RelayError::LimitExceeded {
            resource: "gif_frames",
            limit: MAX_GIF_FRAMES,
        });
    }

    let canvas_width = first.width;
    let canvas_height = first.height;
    for frame in frames {
        if frame.width != canvas_width || frame.height != canvas_height {
            return Err(RelayError::InvalidArgument(format!(
                "all GIF frames must match canvas dimensions {}x{}, got {}x{}",
                canvas_width, canvas_height, frame.width, frame.height
            )));
        }
    }

    // Header (6) + Logical Screen Descriptor (7) + 256-entry Global Color Table (768)
    // + Netscape loop block (19) + trailer (1).
    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(&canvas_width.to_le_bytes());
    out.extend_from_slice(&canvas_height.to_le_bytes());
    // Packed field: global color table = 1, color resolution = 7, sort = 0, size = 7 (256 entries).
    out.push(0xF7);
    out.push(0x00); // background color index
    out.push(0x00); // pixel aspect ratio

    write_global_color_table(&mut out);

    // NETSCAPE2.0 looping application extension (infinite loop).
    out.extend_from_slice(&[
        0x21, 0xFF, 0x0B, b'N', b'E', b'T', b'S', b'C', b'A', b'P', b'E', b'2', b'.', b'0', 0x03,
        0x01, 0x00, 0x00, 0x00,
    ]);

    for frame in frames {
        // Graphic Control Extension.
        out.extend_from_slice(&[0x21, 0xF9, 0x04, 0x04]);
        out.extend_from_slice(&frame.delay_cs.to_le_bytes());
        out.extend_from_slice(&[0x00, 0x00]);

        // Image Descriptor.
        out.push(0x2C);
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&frame.width.to_le_bytes());
        out.extend_from_slice(&frame.height.to_le_bytes());
        out.push(0x00); // no local color table, not interlaced

        // LZW Minimum Code Size = 8 bits (256 colors -> Clear=256, EOI=257).
        out.push(8);
        let lzw_bytes = encode_clear_code_lzw(&frame.palette_indices, effective_max)?;
        for sub_block in lzw_bytes.chunks(255) {
            let sub_len = u8::try_from(sub_block.len()).unwrap_or(255);
            check_budget(
                out.len(),
                usize::from(sub_len).saturating_add(1),
                effective_max,
            )?;
            out.push(sub_len);
            out.extend_from_slice(sub_block);
        }
        check_budget(out.len(), 2, effective_max)?;
        out.push(0x00); // block terminator
    }

    check_budget(out.len(), 1, effective_max)?;
    out.push(0x3B); // GIF trailer
    Ok(out)
}

fn check_budget(current: usize, added: usize, max_bytes: usize) -> Result<(), RelayError> {
    if current.saturating_add(added) > max_bytes {
        return Err(RelayError::LimitExceeded {
            resource: "gif_bytes",
            limit: max_bytes,
        });
    }
    Ok(())
}

/// 6x6x6 RGB cube (indices 0..216) + 40-step grayscale ramp (indices 216..256).
fn write_global_color_table(out: &mut Vec<u8>) {
    for red_step in 0_u8..6 {
        for green_step in 0_u8..6 {
            for blue_step in 0_u8..6 {
                out.push(red_step.saturating_mul(51));
                out.push(green_step.saturating_mul(51));
                out.push(blue_step.saturating_mul(51));
            }
        }
    }
    for gray_idx in 0_u8..40 {
        let level = u16::from(gray_idx)
            .saturating_mul(255)
            .checked_div(39)
            .unwrap_or(0);
        let byte = u8::try_from(level).unwrap_or(255);
        out.push(byte);
        out.push(byte);
        out.push(byte);
    }
}

fn rgb_to_palette_index(red: u8, green: u8, blue: u8) -> u8 {
    let red_step = u16::from(red).saturating_mul(5).saturating_add(127) / 255;
    let green_step = u16::from(green).saturating_mul(5).saturating_add(127) / 255;
    let blue_step = u16::from(blue).saturating_mul(5).saturating_add(127) / 255;
    let idx = red_step
        .saturating_mul(36)
        .saturating_add(green_step.saturating_mul(6))
        .saturating_add(blue_step);
    u8::try_from(idx).unwrap_or(0)
}

/// Emit valid 9-bit GIF LZW stream using periodic `Clear` (256) codes every 240 literals so the
/// decoder dictionary never grows beyond 9-bit code width.
fn encode_clear_code_lzw(indices: &[u8], max_bytes: usize) -> Result<Vec<u8>, RelayError> {
    const CLEAR_CODE: u32 = 256;
    const EOI_CODE: u32 = 257;
    const CODE_BITS: u32 = 9;
    const CLEAR_INTERVAL: usize = 240;

    let mut out = Vec::new();
    let mut bit_buf: u32 = 0;
    let mut bit_count: u32 = 0;

    let mut emit_code = |code: u32| -> Result<(), RelayError> {
        bit_buf |= code << bit_count;
        bit_count = bit_count.saturating_add(CODE_BITS);
        while bit_count >= 8 {
            if out.len() >= max_bytes {
                return Err(RelayError::LimitExceeded {
                    resource: "gif_bytes",
                    limit: max_bytes,
                });
            }
            out.push(u8::try_from(bit_buf & 0xFF).unwrap_or(0));
            bit_buf >>= 8;
            bit_count = bit_count.saturating_sub(8);
        }
        Ok(())
    };

    emit_code(CLEAR_CODE)?;
    let mut since_clear: usize = 0;
    for &pixel in indices {
        emit_code(u32::from(pixel))?;
        since_clear = since_clear.saturating_add(1);
        if since_clear >= CLEAR_INTERVAL {
            emit_code(CLEAR_CODE)?;
            since_clear = 0;
        }
    }
    emit_code(EOI_CODE)?;

    if bit_count > 0 {
        if out.len() >= max_bytes {
            return Err(RelayError::LimitExceeded {
                resource: "gif_bytes",
                limit: max_bytes,
            });
        }
        out.push(u8::try_from(bit_buf & 0xFF).unwrap_or(0));
    }

    Ok(out)
}
