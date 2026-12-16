//! Small `http.rs` unit tests, kept out of the ratcheted router file.

use crate::http::*;
use crate::http_io::find_bytes;

#[test]
fn percent_decoding_is_strict() {
    assert_eq!(decode_segment("ses_abc").as_deref(), Some("ses_abc"));
    assert_eq!(decode_segment("a%20b").as_deref(), Some("a b"));
    assert!(decode_segment("a%zz").is_none());
    assert!(decode_segment("%FF").is_none());
}

#[test]
fn header_terminator_is_found() {
    assert_eq!(find_bytes(b"a\r\n\r\nb", b"\r\n\r\n"), Some(1));
    assert_eq!(find_bytes(b"abc", b"\r\n\r\n"), None);
}
