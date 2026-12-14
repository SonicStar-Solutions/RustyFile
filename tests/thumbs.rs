mod helpers;

use helpers::TestApp;
use image::{Rgb, RgbImage};

fn write_png(app: &TestApp, path: &str, width: u32, height: u32) {
    let img = RgbImage::from_pixel(width, height, Rgb([200, 30, 30]));
    img.save_with_format(app.root_dir.path().join(path), image::ImageFormat::Png)
        .expect("Failed to write test image");
}

#[tokio::test]
async fn thumbnails_require_auth() {
    let app = TestApp::spawn().await;
    let resp = app
        .client
        .get(app.url("/api/thumbs/pic.png"))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn thumbnail_size_variants() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;
    write_png(&app, "pic.png", 400, 200);

    for size in [64u32, 128, 256, 512] {
        let resp = app
            .client
            .get(app.url(&format!("/api/thumbs/pic.png?size={size}")))
            .bearer_auth(&token)
            .send()
            .await
            .expect("Failed to fetch thumbnail");
        assert_eq!(resp.status(), 200, "size {size}");

        let bytes = resp.bytes().await.unwrap();
        let img = image::load_from_memory(&bytes).expect("thumbnail should be a valid image");
        assert!(
            img.width().max(img.height()) <= size,
            "size {size}: got {}x{}",
            img.width(),
            img.height()
        );
    }

    // Default size (300) works without a query parameter.
    let resp = app
        .client
        .get(app.url("/api/thumbs/pic.png"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to fetch default thumbnail");
    assert_eq!(resp.status(), 200);
    let bytes = resp.bytes().await.unwrap();
    let img = image::load_from_memory(&bytes).unwrap();
    assert!(img.width().max(img.height()) <= 300);
}

#[tokio::test]
async fn unsupported_thumbnail_size_is_rejected() {
    let app = TestApp::spawn().await;
    let token = app.create_admin().await;
    write_png(&app, "pic.png", 50, 50);

    let resp = app
        .client
        .get(app.url("/api/thumbs/pic.png?size=999"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("Failed to fetch thumbnail");
    assert_eq!(resp.status(), 400);
}
