mod helpers;

use base64::Engine;
use helpers::TestApp;
use sha2::{Digest, Sha256};

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[tokio::test]
async fn tus_chunk_checksum_is_verified() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;
    let content = b"chunked upload content";

    // Create the upload.
    let resp = app
        .client
        .post(app.url("/api/tus"))
        .bearer_auth(&token)
        .header("Upload-Length", content.len().to_string())
        .header("Upload-Metadata", format!("filename {}", b64(b"tus.txt")))
        .header("Tus-Resumable", "1.0.0")
        .send()
        .await
        .expect("Failed to create upload");
    assert_eq!(resp.status(), 201);
    let location = resp
        .headers()
        .get("location")
        .expect("Location header missing")
        .to_str()
        .unwrap()
        .to_string();

    // Wrong checksum: rejected with 460 and nothing appended.
    let wrong = b64(&[0u8; 32]);
    let resp = app
        .client
        .patch(app.url(&location))
        .bearer_auth(&token)
        .header("Upload-Offset", "0")
        .header("Content-Type", "application/offset+octet-stream")
        .header("Upload-Checksum", format!("sha256 {wrong}"))
        .header("Tus-Resumable", "1.0.0")
        .body(content.to_vec())
        .send()
        .await
        .expect("Failed to send chunk");
    assert_eq!(resp.status().as_u16(), 460);

    let resp = app
        .client
        .head(app.url(&location))
        .bearer_auth(&token)
        .header("Tus-Resumable", "1.0.0")
        .send()
        .await
        .expect("Failed to query offset");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("upload-offset")
            .unwrap()
            .to_str()
            .unwrap(),
        "0",
        "rejected chunk must not advance the offset"
    );

    // Correct checksum: accepted and completed.
    let good = b64(&Sha256::digest(content));
    let resp = app
        .client
        .patch(app.url(&location))
        .bearer_auth(&token)
        .header("Upload-Offset", "0")
        .header("Content-Type", "application/offset+octet-stream")
        .header("Upload-Checksum", format!("sha256 {good}"))
        .header("Tus-Resumable", "1.0.0")
        .body(content.to_vec())
        .send()
        .await
        .expect("Failed to send chunk");
    assert_eq!(resp.status(), 204);

    let saved = std::fs::read(app.root_dir.path().join("tus.txt")).unwrap();
    assert_eq!(
        saved,
        content,
        "saved content: {:?}",
        String::from_utf8_lossy(&saved)
    );
}
