use super::*;
use std::os::unix::net::UnixListener;
use tear_pbt::prelude::*;

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[test]
fn peer_uid_is_accepted_iff_it_matches_the_expected_uid() {
    let dir = std::env::temp_dir().join(format!("hans-cdp-peer-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("cdp.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let client = UnixStream::connect(&path).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let uid = current_uid();
    check_peer_uid(&client, uid).expect("the current uid must be accepted");
    assert_eq!(
        check_peer_uid(&client, uid.wrapping_add(1)),
        Err("browser CDP peer rejected".to_string())
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tear_pbt::test]
fn peer_uid_acceptance_requires_an_exact_match() {
    property(
        (
            gens::u32_range(0..=1_000_000),
            gens::u32_range(0..=1_000_000),
            gens::bool(),
        ),
        |cx, (peer, expected, skip)| {
            cx.collect("peer-uid");
            let expected = if skip { None } else { Some(expected) };
            let allowed = peer_uid_allowed_or_skipped(peer, expected);
            match expected {
                None => prop_assert!(allowed, "None must skip the check"),
                Some(expected) => prop_assert_eq!(
                    allowed,
                    peer == expected,
                    "peer {} expected {}",
                    peer,
                    expected
                ),
            }
        },
    )
    .check();
}
