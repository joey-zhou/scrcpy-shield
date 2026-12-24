use serde::Serialize;

use crate::adb::client::validate_android_package_name;
use crate::adb::server_jar::ScrcpyProtocolVersion;

pub const CODEC_ID_H264: u32 = 0x68_32_36_34; // "h264"
pub const CODEC_ID_H265: u32 = 0x68_32_36_35; // "h265"
pub const CODEC_ID_AV1: u32 = 0x00_61_76_31; // "\0av1"

/// Legacy scrcpy v3.1 frame header bits (config=bit 63, keyframe=bit 62).
pub const PACKET_FLAG_CONFIG: u64 = 1u64 << 63;
pub const PACKET_FLAG_KEY_FRAME: u64 = 1u64 << 62;
pub const PACKET_PTS_MASK: u64 = !(PACKET_FLAG_CONFIG | PACKET_FLAG_KEY_FRAME);

/// scrcpy v5.2 shifted frame header bits to reserve bit 63 for dynamic session meta packets.
pub const V5_PACKET_FLAG_SESSION: u64 = 1u64 << 63;
pub const V5_PACKET_FLAG_CONFIG: u64 = 1u64 << 62;
pub const V5_PACKET_FLAG_KEY_FRAME: u64 = 1u64 << 61;
pub const V5_PACKET_PTS_MASK: u64 =
    !(V5_PACKET_FLAG_SESSION | V5_PACKET_FLAG_CONFIG | V5_PACKET_FLAG_KEY_FRAME);

pub const MAX_VIDEO_PACKET_BYTES: u32 = 16 * 1024 * 1024;

// scrcpy v3.1 / v5.2 shared control message type IDs (ControlMessage.java).
pub const MSG_TYPE_INJECT_KEYCODE: u8 = 0;
pub const MSG_TYPE_INJECT_TEXT: u8 = 1;
pub const MSG_TYPE_INJECT_TOUCH_EVENT: u8 = 2;
pub const MSG_TYPE_BACK_OR_SCREEN_ON: u8 = 4;
pub const MSG_TYPE_SET_DISPLAY_POWER: u8 = 10;
pub const MSG_TYPE_START_APP: u8 = 16;
pub const MSG_TYPE_RESET_VIDEO: u8 = 17;

pub const INJECT_TEXT_MAX_BYTES: usize = 300;
pub const START_APP_MAX_BYTES: usize = 255;

// Android MotionEvent / KeyEvent actions.
pub const ACTION_DOWN: u8 = 0;
pub const ACTION_UP: u8 = 1;
pub const ACTION_MOVE: u8 = 2;

/// Standard scrcpy virtual finger pointer ID (-2i64 as u64).
pub const POINTER_ID_GENERIC_FINGER: u64 = 0xFFFF_FFFF_FFFF_FFFE;

// Binary WebSocket frame tags sent from scrcpy-shield to the browser WebCodecs HUD.
pub const WS_FRAME_META: u8 = 0x01;
pub const WS_FRAME_VIDEO: u8 = 0x02;
pub const WS_FRAME_VAULT_BLANK: u8 = 0x03;

pub const WS_VIDEO_FLAG_CONFIG: u8 = 0x01;
pub const WS_VIDEO_FLAG_KEY_FRAME: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    H264,
    H265,
    Av1,
}

impl VideoCodec {
    pub fn from_id(id: u32) -> Result<Self, String> {
        match id {
            CODEC_ID_H264 => Ok(Self::H264),
            CODEC_ID_H265 => Ok(Self::H265),
            CODEC_ID_AV1 => Ok(Self::Av1),
            other => Err(format!("unsupported scrcpy video codec id: 0x{other:08x}")),
        }
    }

    pub fn ws_code(self) -> u8 {
        match self {
            Self::H264 => 1,
            Self::H265 => 2,
            Self::Av1 => 3,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::H265 => "h265",
            Self::Av1 => "av1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VideoStreamMeta {
    pub device_name: String,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoPacketHeader {
    pub pts_us: u64,
    pub is_config: bool,
    pub is_key_frame: bool,
    pub packet_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedStreamPacket {
    Session {
        width: u32,
        height: u32,
        is_client_resize: bool,
    },
    Frame(VideoPacketHeader),
}

pub fn parse_device_name(raw: &[u8; 64]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

/// Parses scrcpy v5.2 initial 4-byte video stream codec header.
pub fn parse_video_codec_header(raw: &[u8; 4]) -> Result<VideoCodec, String> {
    let codec_id = u32::from_be_bytes(*raw);
    VideoCodec::from_id(codec_id)
}

/// Parses legacy scrcpy v3.1 12-byte `[codec_id][width][height]` video header.
pub fn parse_video_header(raw: &[u8; 12]) -> Result<(VideoCodec, u32, u32), String> {
    let codec_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let width = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let height = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let codec = VideoCodec::from_id(codec_id)?;
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err(format!("invalid scrcpy video dimensions: {width}x{height}"));
    }
    Ok((codec, width, height))
}

/// Parses a 12-byte packet header for either scrcpy v5.2 (session meta + shifted flags) or v3.1.
pub fn parse_stream_packet_header(
    raw: &[u8; 12],
    version: ScrcpyProtocolVersion,
) -> Result<ParsedStreamPacket, String> {
    match version {
        ScrcpyProtocolVersion::V3_1 => parse_frame_header(raw).map(ParsedStreamPacket::Frame),
        ScrcpyProtocolVersion::V5_2 => {
            let pts_and_flags = u64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            if (pts_and_flags & V5_PACKET_FLAG_SESSION) != 0 {
                let flags = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let width = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
                let height = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
                if width == 0 || height == 0 || width > 16384 || height > 16384 {
                    return Err(format!(
                        "invalid scrcpy v5.2 session dimensions: {width}x{height}"
                    ));
                }
                return Ok(ParsedStreamPacket::Session {
                    width,
                    height,
                    is_client_resize: (flags & 1) != 0,
                });
            }

            let packet_size = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
            if packet_size > MAX_VIDEO_PACKET_BYTES {
                return Err(format!(
                    "video packet size {packet_size} exceeds safety cap {MAX_VIDEO_PACKET_BYTES}"
                ));
            }
            let is_config = (pts_and_flags & V5_PACKET_FLAG_CONFIG) != 0;
            let is_key_frame = (pts_and_flags & V5_PACKET_FLAG_KEY_FRAME) != 0;
            let pts_us = if is_config {
                0
            } else {
                pts_and_flags & V5_PACKET_PTS_MASK
            };
            Ok(ParsedStreamPacket::Frame(VideoPacketHeader {
                pts_us,
                is_config,
                is_key_frame,
                packet_size,
            }))
        }
    }
}

pub fn parse_frame_header(raw: &[u8; 12]) -> Result<VideoPacketHeader, String> {
    let pts_and_flags = u64::from_be_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let packet_size = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if packet_size > MAX_VIDEO_PACKET_BYTES {
        return Err(format!(
            "video packet size {packet_size} exceeds safety cap {MAX_VIDEO_PACKET_BYTES}"
        ));
    }

    let is_config = (pts_and_flags & PACKET_FLAG_CONFIG) != 0;
    let is_key_frame = (pts_and_flags & PACKET_FLAG_KEY_FRAME) != 0;
    let pts_us = if is_config {
        0
    } else {
        pts_and_flags & PACKET_PTS_MASK
    };

    Ok(VideoPacketHeader {
        pts_us,
        is_config,
        is_key_frame,
        packet_size,
    })
}

pub fn encode_ws_meta_frame(meta: &VideoStreamMeta) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.push(WS_FRAME_META);
    out.push(meta.codec.ws_code());
    out.extend_from_slice(&meta.width.to_be_bytes());
    out.extend_from_slice(&meta.height.to_be_bytes());
    out
}

pub fn encode_ws_video_frame(header: &VideoPacketHeader, payload: &[u8]) -> Vec<u8> {
    let mut flags = 0u8;
    if header.is_config {
        flags |= WS_VIDEO_FLAG_CONFIG;
    }
    if header.is_key_frame {
        flags |= WS_VIDEO_FLAG_KEY_FRAME;
    }
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(WS_FRAME_VIDEO);
    out.push(flags);
    out.extend_from_slice(&header.pts_us.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn encode_ws_vault_blank_frame() -> Vec<u8> {
    vec![WS_FRAME_VAULT_BLANK]
}

/// Encodes a 32-byte scrcpy `TYPE_INJECT_TOUCH_EVENT` control message.
pub fn encode_inject_touch(
    action: u8,
    pointer_id: u64,
    x: i32,
    y: i32,
    screen_width: u16,
    screen_height: u16,
    pressure: u16,
) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0] = MSG_TYPE_INJECT_TOUCH_EVENT;
    buf[1] = action;
    buf[2..10].copy_from_slice(&pointer_id.to_be_bytes());
    buf[10..14].copy_from_slice(&x.to_be_bytes());
    buf[14..18].copy_from_slice(&y.to_be_bytes());
    buf[18..20].copy_from_slice(&screen_width.to_be_bytes());
    buf[20..22].copy_from_slice(&screen_height.to_be_bytes());
    buf[22..24].copy_from_slice(&pressure.to_be_bytes());
    // action_button (4 bytes) and buttons (4 bytes) stay 0 for touch events.
    buf
}

/// Encodes a 14-byte scrcpy `TYPE_INJECT_KEYCODE` control message.
pub fn encode_inject_keycode(action: u8, keycode: i32, repeat: i32, meta_state: i32) -> [u8; 14] {
    let mut buf = [0u8; 14];
    buf[0] = MSG_TYPE_INJECT_KEYCODE;
    buf[1] = action;
    buf[2..6].copy_from_slice(&keycode.to_be_bytes());
    buf[6..10].copy_from_slice(&repeat.to_be_bytes());
    buf[10..14].copy_from_slice(&meta_state.to_be_bytes());
    buf
}

/// Encodes a scrcpy `TYPE_INJECT_TEXT` message (UTF-8 payload capped at 300 bytes).
pub fn encode_inject_text(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err("text payload must not be empty".to_string());
    }
    if bytes.len() > INJECT_TEXT_MAX_BYTES {
        return Err(format!(
            "text payload length {} exceeds scrcpy limit ({INJECT_TEXT_MAX_BYTES} bytes)",
            bytes.len()
        ));
    }
    let mut buf = Vec::with_capacity(5 + bytes.len());
    buf.push(MSG_TYPE_INJECT_TEXT);
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(buf)
}

/// Encodes a scrcpy `TYPE_START_APP` packet (1-byte length prefix per ControlMessageReader.parseStartApp).
pub fn encode_start_app(package: &str, force_stop: bool) -> Result<Vec<u8>, String> {
    let validated = validate_android_package_name(package)?;
    let wire = if force_stop {
        format!("+{validated}")
    } else {
        validated
    };
    let bytes = wire.as_bytes();
    if bytes.len() > START_APP_MAX_BYTES {
        return Err(format!(
            "package spec length {} exceeds scrcpy TYPE_START_APP limit ({START_APP_MAX_BYTES} bytes)",
            bytes.len()
        ));
    }
    let mut buf = Vec::with_capacity(2 + bytes.len());
    buf.push(MSG_TYPE_START_APP);
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    Ok(buf)
}

pub fn encode_back_or_screen_on(action: u8) -> [u8; 2] {
    [MSG_TYPE_BACK_OR_SCREEN_ON, action]
}

pub fn encode_set_display_power(on: bool) -> [u8; 2] {
    [MSG_TYPE_SET_DISPLAY_POWER, u8::from(on)]
}

pub fn encode_reset_video() -> [u8; 1] {
    [MSG_TYPE_RESET_VIDEO]
}

/// Builds linear-interpolated touch packets for a swipe gesture.
pub fn encode_swipe_packets(
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    screen_width: u16,
    screen_height: u16,
    steps: u32,
) -> Vec<[u8; 32]> {
    let steps = steps.clamp(2, 60);
    let mut packets = Vec::with_capacity((steps + 2) as usize);
    packets.push(encode_inject_touch(
        ACTION_DOWN,
        POINTER_ID_GENERIC_FINGER,
        x1,
        y1,
        screen_width,
        screen_height,
        0xFFFF,
    ));
    for i in 1..=steps {
        let ratio = f64::from(i) / f64::from(steps);
        let x = (f64::from(x1) + f64::from(x2 - x1) * ratio).round() as i32;
        let y = (f64::from(y1) + f64::from(y2 - y1) * ratio).round() as i32;
        packets.push(encode_inject_touch(
            ACTION_MOVE,
            POINTER_ID_GENERIC_FINGER,
            x,
            y,
            screen_width,
            screen_height,
            0xFFFF,
        ));
    }
    packets.push(encode_inject_touch(
        ACTION_UP,
        POINTER_ID_GENERIC_FINGER,
        x2,
        y2,
        screen_width,
        screen_height,
        0x0000,
    ));
    packets
}

/// Extracts a WebCodecs AVC codec string (`avc1.PPCCLL`) from an Annex-B H.264 SPS NALU if present.
pub fn parse_avc_codec_string(annexb: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + 4 < annexb.len() {
        let start_len = if annexb[i..].starts_with(&[0, 0, 0, 1]) {
            4
        } else if annexb[i..].starts_with(&[0, 0, 1]) {
            3
        } else {
            i += 1;
            continue;
        };
        let nalu_start = i + start_len;
        if nalu_start + 3 < annexb.len() {
            let nalu_type = annexb[nalu_start] & 0x1F;
            if nalu_type == 7 {
                let profile = annexb[nalu_start + 1];
                let constraint = annexb[nalu_start + 2];
                let level = annexb[nalu_start + 3];
                return Some(format!("avc1.{profile:02x}{constraint:02x}{level:02x}"));
            }
        }
        i = nalu_start;
    }
    None
}
