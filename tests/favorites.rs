mod helpers;

use helpers::TestApp;

async fn favorites(app: &TestApp, token: &str) -> Vec<String> {
    let resp = app
        .client
        .get(app.url("/api/favorites"))
        .bearer_auth(token)
        .send()
        .await
        .expect("Failed to list favorites");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    body["favorites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

async fn recent(app: &TestApp, token: &str, query: &str) -> Vec<serde_json::Value> {
    let resp = app
        .client
        .get(app.url(&format!("/api/recent{query}")))
        .bearer_auth(token)
        .send()
        .await
        .expect("Failed to list recent");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    body["entries"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn favorites_and_recent_require_auth() {
    let app = TestApp::spawn().await;
    assert_eq!(
        app.client
            .get(app.url("/api/favorites"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        app.client
            .get(app.url("/api/recent"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test]
async fn favorites_roundtrip() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;
    app.write_file("f.txt", b"x");
    app.write_file("d/n.txt", b"y");

    for path in ["f.txt", "d"] {
        let resp = app
            .client
            .put(app.url(&format!("/api/favorites/{path}")))
            .bearer_auth(&token)
            .send()
            .await
            .expect("Failed to favorite");
        assert_eq!(resp.status(), 204);
    }

    let mut listed = favorites(&app, &token).await;
    listed.sort();
    assert_eq!(listed, vec!["d".to_string(), "f.txt".to_string()]);

    let resp = app
        .client
        .delete(app.url("/api/favorites/f.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to unfavorite");
    assert_eq!(resp.status(), 204);

    assert_eq!(favorites(&app, &token).await, vec!["d".to_string()]);
}

#[tokio::test]
async fn deleted_favorites_are_hidden() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;
    app.write_file("gone.txt", b"x");

    app.client
        .put(app.url("/api/favorites/gone.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(favorites(&app, &token).await.len(), 1);

    app.client
        .delete(app.url("/api/fs/gone.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert!(favorites(&app, &token).await.is_empty());
}

#[tokio::test]
async fn favoriting_missing_path_is_404() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    let resp = app
        .client
        .put(app.url("/api/favorites/nope.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to favorite");
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn recent_lists_latest_event_per_path() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;

    for (path, content) in [("a.txt", "one"), ("b.txt", "two")] {
        app.client
            .put(app.url(&format!("/api/fs/{path}")))
            .bearer_auth(&token)
            .body(content)
            .send()
            .await
            .unwrap();
    }
    // Touch a.txt again so it becomes the most recent.
    app.client
        .put(app.url("/api/fs/a.txt"))
        .bearer_auth(&token)
        .body("one updated")
        .send()
        .await
        .unwrap();

    let entries = recent(&app, &token, "").await;
    let paths: Vec<&str> = entries
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, vec!["a.txt", "b.txt"]);

    // Deleting b.txt removes it from the feed.
    app.client
        .delete(app.url("/api/fs/b.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    let entries = recent(&app, &token, "").await;
    assert!(entries.iter().all(|e| e["path"] != "b.txt"));

    // Limit is honoured.
    let entries = recent(&app, &token, "?limit=1").await;
    assert_eq!(entries.len(), 1);
}
