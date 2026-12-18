use std::io::Cursor;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use png::{BitDepth, ColorType, Decoder, Encoder, Transformations};

#[derive(Debug, Clone, Copy)]
pub struct CropRegion {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone)]
pub struct CroppedImage {
    pub png_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub vault_masked: bool,
}

impl CroppedImage {
    pub fn to_base64(&self) -> String {
        STANDARD.encode(&self.png_bytes)
    }
}

/// Generates a deterministic dark crimson-bordered placeholder PNG when Protected App Vault is active,
/// ensuring zero pixels ever leave the device.
pub fn encode_vault_blank_png() -> Result<CroppedImage, String> {
    const W: u32 = 320;
    const H: u32 = 180;
    let mut rgb = vec![0u8; (W * H * 3) as usize];

    for y in 0..H {
        for x in 0..W {
            let border = !(4..W - 4).contains(&x) || !(4..H - 4).contains(&y);
            let idx = ((y * W + x) * 3) as usize;
            if border {
                rgb[idx] = 0xEF;
                rgb[idx + 1] = 0x44;
                rgb[idx + 2] = 0x44;
            } else {
                rgb[idx] = 0x05;
                rgb[idx + 1] = 0x07;
                rgb[idx + 2] = 0x0C;
            }
        }
    }

    let png_bytes = encode_rgb_png(W, H, &rgb)?;
    Ok(CroppedImage {
        png_bytes,
        width: W,
        height: H,
        vault_masked: true,
    })
}

/// Crops an Android `screencap -p` PNG using video-space coordinates and downscales to `max_dim`.
pub fn crop_and_resize_png(
    raw_png: &[u8],
    video_width: u16,
    video_height: u16,
    region: Option<CropRegion>,
    padding: u32,
    max_dim: u32,
) -> Result<CroppedImage, String> {
    let mut decoder = Decoder::new(Cursor::new(raw_png));
    decoder.set_transformations(Transformations::EXPAND | Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("failed to decode Android screencap PNG header: {e}"))?;

    let mut src_buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut src_buf)
        .map_err(|e| format!("failed to decode Android screencap PNG frame: {e}"))?;
    let src_bytes = &src_buf[..info.buffer_size()];
    let img_w = info.width;
    let img_h = info.height;
    if img_w == 0 || img_h == 0 {
        return Err("screencap PNG has zero dimensions".to_string());
    }

    let (crop_x, crop_y, crop_w, crop_h) = match region {
        Some(r) => map_video_region_to_image(r, video_width, video_height, img_w, img_h, padding)?,
        None => (0, 0, img_w, img_h),
    };

    let cap = max_dim.clamp(64, 1280);
    let (out_w, out_h) = if crop_w > cap || crop_h > cap {
        let scale = f64::from(cap) / f64::from(crop_w.max(crop_h));
        (
            ((f64::from(crop_w) * scale).round() as u32).max(1),
            ((f64::from(crop_h) * scale).round() as u32).max(1),
        )
    } else {
        (crop_w, crop_h)
    };

    let mut out_rgb = vec![0u8; (out_w * out_h * 3) as usize];
    for oy in 0..out_h {
        let sy = crop_y + ((u64::from(oy) * u64::from(crop_h)) / u64::from(out_h)) as u32;
        let sy = sy.min(img_h - 1);
        for ox in 0..out_w {
            let sx = crop_x + ((u64::from(ox) * u64::from(crop_w)) / u64::from(out_w)) as u32;
            let sx = sx.min(img_w - 1);
            let [r, g, b] = sample_rgb(src_bytes, info.color_type, img_w, sx, sy)?;
            let dst = ((oy * out_w + ox) * 3) as usize;
            out_rgb[dst] = r;
            out_rgb[dst + 1] = g;
            out_rgb[dst + 2] = b;
        }
    }

    let png_bytes = encode_rgb_png(out_w, out_h, &out_rgb)?;
    Ok(CroppedImage {
        png_bytes,
        width: out_w,
        height: out_h,
        vault_masked: false,
    })
}

fn map_video_region_to_image(
    region: CropRegion,
    video_w: u16,
    video_h: u16,
    img_w: u32,
    img_h: u32,
    padding: u32,
) -> Result<(u32, u32, u32, u32), String> {
    if region.width <= 0 || region.height <= 0 {
        return Err("crop width and height must be positive".to_string());
    }

    let sx = if video_w > 0 {
        f64::from(img_w) / f64::from(video_w)
    } else {
        1.0
    };
    let sy = if video_h > 0 {
        f64::from(img_h) / f64::from(video_h)
    } else {
        1.0
    };
    let pad_x = (f64::from(padding) * sx).round() as i64;
    let pad_y = (f64::from(padding) * sy).round() as i64;

    let left = ((f64::from(region.x) * sx).floor() as i64 - pad_x).clamp(0, i64::from(img_w) - 1);
    let top = ((f64::from(region.y) * sy).floor() as i64 - pad_y).clamp(0, i64::from(img_h) - 1);
    let right = ((f64::from(region.x + region.width) * sx).ceil() as i64 + pad_x)
        .clamp(left + 1, i64::from(img_w));
    let bottom = ((f64::from(region.y + region.height) * sy).ceil() as i64 + pad_y)
        .clamp(top + 1, i64::from(img_h));

    Ok((
        left as u32,
        top as u32,
        (right - left) as u32,
        (bottom - top) as u32,
    ))
}

fn sample_rgb(
    buf: &[u8],
    color_type: ColorType,
    img_w: u32,
    x: u32,
    y: u32,
) -> Result<[u8; 3], String> {
    let pixel = (y as usize) * (img_w as usize) + (x as usize);
    match color_type {
        ColorType::Rgba => {
            let i = pixel * 4;
            Ok([buf[i], buf[i + 1], buf[i + 2]])
        }
        ColorType::Rgb => {
            let i = pixel * 3;
            Ok([buf[i], buf[i + 1], buf[i + 2]])
        }
        ColorType::GrayscaleAlpha => {
            let v = buf[pixel * 2];
            Ok([v, v, v])
        }
        ColorType::Grayscale => {
            let v = buf[pixel];
            Ok([v, v, v])
        }
        other => Err(format!("unsupported screencap PNG color type: {other:?}")),
    }
}

fn encode_rgb_png(width: u32, height: u32, rgb: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgb);
        encoder.set_depth(BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("failed to write PNG header: {e}"))?;
        writer
            .write_image_data(rgb)
            .map_err(|e| format!("failed to write PNG image data: {e}"))?;
    }
    Ok(out)
}
