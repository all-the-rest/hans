use super::*;
use std::os::fd::AsRawFd;

#[test]
fn pipe_write_times_out_on_a_full_pipe_and_closes_the_writer() {
    let (reader, writer) = std::io::pipe().unwrap();
    let fd = writer.as_raw_fd();
    // A short timeout keeps the test fast; production uses PIPE_WRITE_TIMEOUT.
    let writer = Writer::pipe(Box::new(writer), fd, Duration::from_millis(50)).unwrap();
    let payload = "x".repeat(1024);
    let mut timeout_error = None;
    // Far more than any pipe capacity: the browser side never reads.
    for _ in 0..4096 {
        match writer.write_message(&payload) {
            Ok(()) => continue,
            Err(error) => {
                timeout_error = Some(error);
                break;
            }
        }
    }
    assert_eq!(timeout_error.as_deref(), Some(PIPE_WRITE_TIMEOUT_ERROR));
    // The timed-out pipe was dropped: later writes fail immediately instead
    // of blocking again, and the caller can close the client.
    assert_eq!(
        writer.write_message("x").unwrap_err(),
        "browser CDP connection closed"
    );
    drop(reader);
}

#[test]
fn pipe_write_succeeds_while_the_peer_reads() {
    let (mut reader, writer) = std::io::pipe().unwrap();
    let fd = writer.as_raw_fd();
    let writer = Writer::pipe(Box::new(writer), fd, Duration::from_millis(500)).unwrap();
    let drain = std::thread::spawn(move || {
        let mut buffer = [0u8; 64];
        let mut total = 0;
        while let Ok(read) = reader.read(&mut buffer) {
            if read == 0 {
                break;
            }
            total += read;
        }
        total
    });
    writer.write_message("{\"id\":1}").unwrap();
    writer.write_message("{\"id\":2}").unwrap();
    writer.close();
    assert_eq!(drain.join().unwrap(), 18);
}
