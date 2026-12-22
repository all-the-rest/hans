use super::*;

#[test]
fn rfc6455_accept_vector_matches() {
    assert_eq!(
        websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn frames_roundtrip_masked_and_unmasked() {
    let frame = WsFrame {
        fin: true,
        opcode: 0x1,
        payload: b"hello world".to_vec(),
    };
    let masked = encode_ws_frame(&frame, Some([1, 2, 3, 4])).unwrap();
    let (parsed, used) = parse_ws_frame(&masked, false).unwrap().unwrap();
    assert_eq!(used, masked.len());
    assert_eq!(parsed, frame);
    assert!(parse_ws_frame(&masked, true).is_err());
    let plain = encode_ws_frame(&frame, None).unwrap();
    assert_eq!(parse_ws_frame(&plain, true).unwrap().unwrap().0, frame);
    assert!(parse_ws_frame(&plain[..3], true).unwrap().is_none());
}

#[test]
fn hostile_frames_are_rejected_before_allocation() {
    let mut rsv = [0x80, 0x00];
    rsv[0] |= 0x40;
    assert!(parse_ws_frame(&rsv, false).is_err());
    assert!(parse_ws_frame(&[0x08, 0x80], false).is_err()); // fragmented close
    assert!(parse_ws_frame(&[0x82, 126, 0, 125], true).is_err()); // non-minimal
    assert!(parse_ws_frame(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0, 0], true).is_err());
    assert!(parse_ws_frame(&[0x83, 0], true).is_err()); // reserved opcode
    assert!(encode_ws_frame(
        &WsFrame {
            fin: true,
            opcode: 0x1,
            payload: vec![0; MAX_FRAME_BYTES + 1],
        },
        None
    )
    .is_err());
}

#[test]
fn large_payload_length_roundtrips() {
    let payload = vec![7u8; 70_000];
    let frame = WsFrame {
        fin: true,
        opcode: 0x2,
        payload: payload.clone(),
    };
    let encoded = encode_ws_frame(&frame, None).unwrap();
    assert_eq!(encoded[1], 127);
    let (parsed, used) = parse_ws_frame(&encoded, true).unwrap().unwrap();
    assert_eq!(used, encoded.len());
    assert_eq!(parsed.payload, payload);
}

#[test]
fn nul_messages_split_multiple_complete_and_partial() {
    let mut buffer = b"{\"id\":1}\0{\"id\":2,\"method\":\"x\"}\0{\"id\":3".to_vec();
    assert_eq!(
        take_nul_message(&mut buffer, 1024).unwrap().unwrap(),
        b"{\"id\":1}"
    );
    assert_eq!(
        take_nul_message(&mut buffer, 1024).unwrap().unwrap(),
        b"{\"id\":2,\"method\":\"x\"}"
    );
    assert_eq!(take_nul_message(&mut buffer, 1024).unwrap(), None);
    buffer.extend_from_slice(b"}\0");
    assert_eq!(
        take_nul_message(&mut buffer, 1024).unwrap().unwrap(),
        b"{\"id\":3}"
    );
    assert!(buffer.is_empty());
    assert_eq!(take_nul_message(&mut buffer, 1024).unwrap(), None);
}

#[test]
fn nul_message_cap_rejects_instead_of_growing_unbounded() {
    // No terminator yet and already over the cap.
    let mut buffer = vec![b'a'; 17];
    assert!(take_nul_message(&mut buffer, 16).is_err());
    assert!(buffer.is_empty());
    // A terminated message over the cap is rejected and drained too.
    let mut buffer = b"0123456789abcdefg\0tail".to_vec();
    assert!(take_nul_message(&mut buffer, 16).is_err());
    assert_eq!(buffer, b"tail");
}
