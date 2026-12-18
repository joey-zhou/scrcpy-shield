pub mod protocol;
pub mod session;

#[cfg(test)]
mod tests {
    use super::protocol::{
        encode_back_or_screen_on, encode_inject_keycode, encode_inject_text, encode_inject_touch,
        encode_reset_video, encode_swipe_packets, encode_ws_video_frame, parse_avc_codec_string,
        parse_device_name, parse_frame_header, parse_video_header, VideoCodec, ACTION_DOWN,
        ACTION_UP, CODEC_ID_H264, MSG_TYPE_INJECT_KEYCODE, MSG_TYPE_INJECT_TEXT,
        MSG_TYPE_INJECT_TOUCH_EVENT, MSG_TYPE_RESET_VIDEO, PACKET_FLAG_CONFIG,
        PACKET_FLAG_KEY_FRAME, POINTER_ID_GENERIC_FINGER, WS_FRAME_VIDEO, WS_VIDEO_FLAG_KEY_FRAME,
    };

    #[test]
    fn decodes_scrcpy_video_meta_and_frame_headers() {
        let mut raw_name = [0u8; 64];
        raw_name[..7].copy_from_slice(b"Pixel 9");
        assert_eq!(parse_device_name(&raw_name), "Pixel 9");

        let mut video_hdr = [0u8; 12];
        video_hdr[0..4].copy_from_slice(&CODEC_ID_H264.to_be_bytes());
        video_hdr[4..8].copy_from_slice(&1080u32.to_be_bytes());
        video_hdr[8..12].copy_from_slice(&1920u32.to_be_bytes());
        let (codec, w, h) = parse_video_header(&video_hdr).expect("valid video header");
        assert_eq!((codec, w, h), (VideoCodec::H264, 1080, 1920));

        // Config packet (bit 63 set)
        let mut cfg_hdr = [0u8; 12];
        cfg_hdr[0..8].copy_from_slice(&PACKET_FLAG_CONFIG.to_be_bytes());
        cfg_hdr[8..12].copy_from_slice(&28u32.to_be_bytes());
        let parsed_cfg = parse_frame_header(&cfg_hdr).expect("config frame");
        assert!(parsed_cfg.is_config);
        assert!(!parsed_cfg.is_key_frame);
        assert_eq!(parsed_cfg.pts_us, 0);
        assert_eq!(parsed_cfg.packet_size, 28);

        // Keyframe with PTS = 16667us
        let pts_and_flags = PACKET_FLAG_KEY_FRAME | 16_667u64;
        let mut key_hdr = [0u8; 12];
        key_hdr[0..8].copy_from_slice(&pts_and_flags.to_be_bytes());
        key_hdr[8..12].copy_from_slice(&4096u32.to_be_bytes());
        let parsed_key = parse_frame_header(&key_hdr).expect("key frame");
        assert!(!parsed_key.is_config);
        assert!(parsed_key.is_key_frame);
        assert_eq!(parsed_key.pts_us, 16_667);

        let ws = encode_ws_video_frame(&parsed_key, &[0, 0, 0, 1, 0x65]);
        assert_eq!(ws[0], WS_FRAME_VIDEO);
        assert_eq!(ws[1], WS_VIDEO_FLAG_KEY_FRAME);
        assert_eq!(u64::from_be_bytes(ws[2..10].try_into().unwrap()), 16_667);

        // Annex-B SPS -> avc1.640028 (High Profile Level 4.0)
        let sps = [0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC];
        assert_eq!(parse_avc_codec_string(&sps).as_deref(), Some("avc1.640028"));
    }

    #[test]
    fn encodes_scrcpy_binary_control_packets_accurately() {
        let touch = encode_inject_touch(
            ACTION_DOWN,
            POINTER_ID_GENERIC_FINGER,
            540,
            960,
            1080,
            1920,
            0xFFFF,
        );
        assert_eq!(touch.len(), 32);
        assert_eq!(touch[0], MSG_TYPE_INJECT_TOUCH_EVENT);
        assert_eq!(touch[1], ACTION_DOWN);
        assert_eq!(
            u64::from_be_bytes(touch[2..10].try_into().unwrap()),
            POINTER_ID_GENERIC_FINGER
        );
        assert_eq!(i32::from_be_bytes(touch[10..14].try_into().unwrap()), 540);
        assert_eq!(i32::from_be_bytes(touch[14..18].try_into().unwrap()), 960);
        assert_eq!(u16::from_be_bytes(touch[18..20].try_into().unwrap()), 1080);
        assert_eq!(u16::from_be_bytes(touch[20..22].try_into().unwrap()), 1920);
        assert_eq!(
            u16::from_be_bytes(touch[22..24].try_into().unwrap()),
            0xFFFF
        );

        let key = encode_inject_keycode(ACTION_UP, 4, 0, 0);
        assert_eq!(key.len(), 14);
        assert_eq!(key[0], MSG_TYPE_INJECT_KEYCODE);
        assert_eq!(key[1], ACTION_UP);
        assert_eq!(i32::from_be_bytes(key[2..6].try_into().unwrap()), 4);

        let text = encode_inject_text("hello").expect("valid text");
        assert_eq!(text[0], MSG_TYPE_INJECT_TEXT);
        assert_eq!(u32::from_be_bytes(text[1..5].try_into().unwrap()), 5);
        assert_eq!(&text[5..], b"hello");
        assert!(encode_inject_text("").is_err());
        assert!(encode_inject_text(&"a".repeat(301)).is_err());

        let swipe = encode_swipe_packets(100, 1000, 100, 200, 1080, 1920, 4);
        assert_eq!(swipe.len(), 6); // 1 DOWN + 4 MOVE + 1 UP
        assert_eq!(swipe.first().unwrap()[1], ACTION_DOWN);
        assert_eq!(swipe.last().unwrap()[1], ACTION_UP);

        assert_eq!(encode_back_or_screen_on(ACTION_DOWN), [4, 0]);
        assert_eq!(encode_reset_video(), [MSG_TYPE_RESET_VIDEO]);
    }
}
