use proptest::prelude::*;
use rtk_api::{SseDecoder, dto::MAX_JSON_BYTES};

#[test]
fn framing_survives_every_split_and_all_line_endings() {
    let source = ": keepalive\r\nevent: response\ndata: {\r\ndata: \"text\":\"日\"}\r\n\r\nevent: end\ndata: {}\n\n";
    let expected = SseDecoder::new().push(source.as_bytes()).unwrap();
    assert_eq!(expected.len(), 2);
    assert_eq!(expected[0].event, "response");
    assert_eq!(expected[0].data, "{\n\"text\":\"日\"}");
    for split in 0..=source.len() {
        let mut parser = SseDecoder::new();
        let mut got = parser.push(&source.as_bytes()[..split]).unwrap();
        got.extend(parser.push(&source.as_bytes()[split..]).unwrap());
        assert_eq!(got, expected, "split {split}");
    }
}

#[test]
fn rejects_invalid_utf8_oversize_and_truncation() {
    assert!(SseDecoder::new().push(b"data: \xff\n\n").is_err());
    assert!(
        SseDecoder::new()
            .push(&vec![b'x'; MAX_JSON_BYTES + 1])
            .is_err()
    );
    let mut parser = SseDecoder::new();
    parser.push(b"data: {\n").unwrap();
    assert!(parser.push(b"}").unwrap().is_empty());
    let mut parser = SseDecoder::new();
    for _ in 0..MAX_JSON_BYTES / 1024 {
        parser.push(&[b'x'; 1024]).unwrap();
    }
    assert!(parser.push(b"x").is_err());
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..4096), width in 1usize..64) {
        let mut parser = SseDecoder::new();
        for chunk in bytes.chunks(width) { if parser.push(chunk).is_err() { return Ok(()); } }
    }
    #[test]
    fn unicode_data_round_trips_at_arbitrary_byte_boundaries(data in "[^\\r\\n]{0,200}", width in 1usize..32) {
        let wire = format!("data: {data}\n\n");
        let mut parser = SseDecoder::new();
        let mut events = Vec::new();
        for chunk in wire.as_bytes().chunks(width) { events.extend(parser.push(chunk).unwrap()); }
        prop_assert_eq!(events.len(), 1);
        prop_assert_eq!(&events[0].data, &data);
    }
}
