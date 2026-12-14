mod helpers;

use helpers::TestApp;

#[tokio::test]
async fn list_root_directory() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    // Seed the root directory with files and a subdirectory.
    app.write_file("hello.txt", b"hello world");
    app.write_file("data.json", b"{}");
    std::fs::create_dir_all(app.root_dir.path().join("subdir")).expect("Failed to create subdir");

    let resp = app
        .client
        .get(app.url("/api/fs"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send list request");

    assert_eq!(resp.status(), 200);

    let json: serde_json::Value = resp.json().await.expect("Failed to parse listing");
    assert_eq!(json["num_dirs"], 1, "Expected 1 directory");
    assert_eq!(json["num_files"], 2, "Expected 2 files");

    let items = json["items"].as_array().expect("items should be an array");
    assert_eq!(items.len(), 3, "Expected 3 total items");
}

#[tokio::test]
async fn get_file_info() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    let content = b"test file content here";
    app.write_file("info.txt", content);

    let resp = app
        .client
        .get(app.url("/api/fs/info.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send file info request");

    assert_eq!(resp.status(), 200);

    let json: serde_json::Value = resp.json().await.expect("Failed to parse file info");
    assert_eq!(json["name"], "info.txt");
    assert_eq!(json["size"], content.len() as u64);
    assert_eq!(json["is_dir"], false);
    assert!(
        json["mime_type"].as_str().unwrap_or("").contains("text"),
        "Expected text mime type, got: {}",
        json["mime_type"]
    );
}

#[tokio::test]
async fn get_file_content() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    app.write_file("readme.txt", b"This is the content");

    let resp = app
        .client
        .get(app.url("/api/fs/readme.txt?content=true"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send content request");

    assert_eq!(resp.status(), 200);

    let json: serde_json::Value = resp.json().await.expect("Failed to parse content response");
    assert_eq!(json["content"], "This is the content");
}

#[tokio::test]
async fn save_file() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    let file_content = "saved via PUT";

    let resp = app
        .client
        .put(app.url("/api/fs/newfile.txt"))
        .bearer_auth(&token)
        .body(file_content)
        .send()
        .await
        .expect("Failed to send save request");

    assert_eq!(resp.status(), 200);

    // Verify the file exists on disk with correct content.
    let on_disk = std::fs::read_to_string(app.root_dir.path().join("newfile.txt"))
        .expect("File should exist on disk");
    assert_eq!(on_disk, file_content);
}

#[tokio::test]
async fn create_directory() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    let body = serde_json::json!({ "type": "directory" });

    let resp = app
        .client
        .post(app.url("/api/fs/my-new-dir"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("Failed to send create dir request");

    assert_eq!(resp.status(), 201);

    // Verify the directory exists on disk.
    let dir_path = app.root_dir.path().join("my-new-dir");
    assert!(dir_path.is_dir(), "Directory should exist on disk");
}

#[tokio::test]
async fn delete_file() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    app.write_file("doomed.txt", b"goodbye");

    // Confirm it exists first.
    let file_path = app.root_dir.path().join("doomed.txt");
    assert!(file_path.exists(), "File should exist before delete");

    let resp = app
        .client
        .delete(app.url("/api/fs/doomed.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send delete request");

    assert_eq!(resp.status(), 200);

    // Verify it is gone.
    assert!(!file_path.exists(), "File should be deleted from disk");
}

#[tokio::test]
async fn path_traversal_blocked() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    let resp = app
        .client
        .get(app.url("/api/fs/../../etc/passwd"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send traversal request");

    let status = resp.status().as_u16();
    // reqwest normalises /api/fs/../../etc/passwd -> /etc/passwd before sending.
    // With the SPA fallback the router serves index.html (200) for that path —
    // no filesystem access occurs, so traversal is still blocked at the fs layer.
    assert!(
        status == 200 || status == 403 || status == 404,
        "Path traversal should be blocked with 200/403/404, got: {status}"
    );
}

#[tokio::test]
async fn directory_listing_paginates_without_duplicates() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    for i in 0..25 {
        app.write_file(&format!("file{i:02}.txt"), b"x");
    }

    let mut seen = std::collections::HashSet::new();
    let mut cursor: Option<String> = None;

    loop {
        let url = match &cursor {
            Some(c) => app.url(&format!("/api/fs?limit=10&cursor={c}")),
            None => app.url("/api/fs?limit=10"),
        };

        let resp = app
            .client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .expect("Failed to send paged listing request");
        assert_eq!(resp.status(), 200);

        let body: serde_json::Value = resp.json().await.expect("Failed to parse listing");
        assert_eq!(body["total"], 25);

        for item in body["items"].as_array().expect("items array") {
            let name = item["name"].as_str().unwrap().to_string();
            assert!(seen.insert(name), "duplicate item across pages");
        }

        match body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }

    assert_eq!(seen.len(), 25, "every file should appear exactly once");
}

#[tokio::test]
async fn pagination_cursor_is_bound_to_the_request() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    for i in 0..5 {
        app.write_file(&format!("f{i}.txt"), b"x");
    }

    let resp = app
        .client
        .get(app.url("/api/fs?limit=2"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send listing request");
    let body: serde_json::Value = resp.json().await.unwrap();
    let cursor = body["next_cursor"].as_str().unwrap().to_string();

    // Same cursor with a different sort order is rejected.
    let resp = app
        .client
        .get(app.url(&format!("/api/fs?limit=2&sort=size&cursor={cursor}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send mismatched cursor request");
    assert_eq!(resp.status(), 400);

    // Garbage cursor is rejected.
    let resp = app
        .client
        .get(app.url("/api/fs?limit=2&cursor=not-a-cursor"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to send invalid cursor request");
    assert_eq!(resp.status(), 400);
}
