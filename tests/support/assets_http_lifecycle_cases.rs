//! Ordinary synthetic user lifecycle: capacity, concurrent session deletion
//! during an admitted upload, and no late retained-original publication.
use super::*;

#[test]
fn ordinary_asset_capacity_and_session_teardown_during_upload() {
    let _fixture = FIXTURE_LOCK.lock().unwrap();
    let server = start("local");
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    );
    let session_value = json_request(
        server.port,
        &auth,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "Asset lifecycle"}).to_string()),
        201,
    );
    let session = session_value["id"].as_str().unwrap();
    let session_path = format!("/api/sessions/{session}");
    let catalog = format!("{session_path}/assets");
    let uploads = format!("{catalog}/uploads");
    let begin = |reference: &str, size: usize, status: u16| {
        let body = json!({"operationRef": reference, "issuedAt": hans::db::now_ms(),
            "displayName": "synthetic.bin", "byteLength": size})
        .to_string();
        json_request(server.port, &auth, "POST", &uploads, Some(&body), status)
    };
    // Ordinary file selection above the configured asset ceiling is rejected
    // before body allocation or a pending operation is created.
    let _ = begin(
        "44444444444444444444444444444444",
        16 * 1024 * 1024 + 1,
        413,
    );
    assert!(
        json_request(server.port, &auth, "GET", &uploads, None, 200)["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let seed = begin("55555555555555555555555555555555", 4, 200);
    let receipt = seed["id"].as_str().unwrap();
    let (status, _, body) = raw_request(
        server.port,
        &auth,
        "POST",
        &format!("{uploads}/{receipt}/content"),
        "application/octet-stream",
        b"seed",
    );
    assert_eq!(status, 200);
    let retained: Value = serde_json::from_slice(&body).unwrap();
    let seed_download = format!("{catalog}/{}/content", retained["id"].as_str().unwrap());

    let pending = begin("66666666666666666666666666666666", 5, 200);
    let receipt = pending["id"].as_str().unwrap();
    let second = begin("77777777777777777777777777777777", 1, 200);
    let _ = begin("88888888888888888888888888888888", 1, 429);
    let cancelled = format!("{uploads}/{}", second["id"].as_str().unwrap());
    assert_eq!(
        json_request(server.port, &auth, "DELETE", &cancelled, None, 200)["cancelled"],
        true
    );

    // Begin a normal upload with the valid receipt but leave its complete body
    // pending. An ordinary concurrent download reports the data plane busy,
    // which establishes that the upload holds its actual operation permit.
    let content = format!("{uploads}/{receipt}/content");
    let head = format!("POST {content} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {auth}\r\nContent-Type: application/octet-stream\r\nContent-Length: 5\r\n\r\n");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    // A competing ordinary download can win the single permit before the
    // upload is admitted. Only that explicit busy response permits retrying
    // the same pending receipt. An unexpected response fails immediately.
    let mut stream = 'admission: loop {
        assert!(
            std::time::Instant::now() < deadline,
            "ordinary upload did not reserve the data plane"
        );
        let mut candidate = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
        candidate
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        candidate.write_all(head.as_bytes()).unwrap();
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "ordinary upload admission did not settle"
            );
            // No response is expected until the admitted upload body arrives.
            // Check for the normal early busy response before each poll.
            match candidate.peek(&mut [0u8; 1]) {
                Ok(n) if n > 0 => {
                    candidate
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    let mut response = Vec::new();
                    candidate.read_to_end(&mut response).unwrap();
                    assert!(
                        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 429 "),
                        "unexpected early upload response"
                    );
                    continue 'admission;
                }
                Ok(_) => panic!("upload connection closed before admission"),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("upload probe failed: {error}"),
            }
            let (status, _, _) = raw_request(
                server.port,
                &auth,
                "GET",
                &seed_download,
                "application/octet-stream",
                b"",
            );
            if status == 429 {
                candidate
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                break 'admission candidate;
            }
            assert_eq!(status, 200);
        }
    };

    // The person deletes their own session while a file transfer is pending.
    // The normal existing lifecycle has priority over late completion.
    let (status, _, _) = raw_request(
        server.port,
        &auth,
        "DELETE",
        &session_path,
        "application/json",
        b"",
    );
    assert_eq!(status, 204);
    let _ = stream.write_all(b"later");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let response_status: u16 = String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(matches!(response_status, 404 | 409));
    let _ = json_request(server.port, &auth, "GET", &catalog, None, 404);

    // Inspect only this synthetic fixture's ordinary post-delete row counts.
    let db = rusqlite::Connection::open_with_flags(
        server.dir.join("hans.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let originals: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM session_assets WHERE session_id=?1",
            [session],
            |row| row.get(0),
        )
        .unwrap();
    let receipts: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM session_asset_receipts WHERE session_id=?1",
            [session],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!((originals, receipts), (0, 0));
    drop(db);
    server.stop();
}
