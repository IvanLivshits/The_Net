use std::path::PathBuf;

use tokio::sync::mpsc;

use super::{DownloadError, Fetched, client, fetch};
use crate::testing::HostPlan;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("net-model-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn part(&self) -> PathBuf {
        self.0.join("model.gguf.part")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn file(bytes: usize) -> Vec<u8> {
    (0..bytes).map(|place| (place % 251) as u8).collect()
}

#[tokio::test]
async fn a_download_brings_the_whole_file_and_reports_its_last_byte() {
    let dir = Dir::new("whole");
    let body = file(300_000);
    let host = HostPlan::of(body.clone()).start().await.unwrap();
    let mut reports = Vec::new();

    fetch(
        &client().unwrap(),
        &host.url("m"),
        &dir.part(),
        300_000,
        |fetched| {
            reports.push(fetched);
        },
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read(dir.part()).unwrap(), body);
    assert_eq!(reports.last().unwrap().bytes, 300_000);
    assert!(reports.is_sorted_by_key(|fetched| fetched.bytes));
    assert_eq!(host.starts(), [0]);
}

#[tokio::test]
async fn a_cut_connection_keeps_the_part_and_the_next_download_goes_on_from_it() {
    let dir = Dir::new("cut");
    let body = file(300_000);
    let host = HostPlan::of(body.clone())
        .cut_the_first_at(100_000)
        .start()
        .await
        .unwrap();
    let client = client().unwrap();

    let cut = fetch(&client, &host.url("m"), &dir.part(), 300_000, |_| {}).await;

    assert!(matches!(cut, Err(DownloadError::Cut)));
    assert_eq!(std::fs::read(dir.part()).unwrap(), &body[..100_000]);

    fetch(&client, &host.url("m"), &dir.part(), 300_000, |_| {})
        .await
        .unwrap();

    assert_eq!(std::fs::read(dir.part()).unwrap(), body);
    assert_eq!(host.starts(), [0, 100_000]);
}

#[tokio::test]
async fn a_paused_download_keeps_what_arrived_and_goes_on_later() {
    let dir = Dir::new("pause");
    let body = file(300_000);
    let host = HostPlan::of(body.clone())
        .hold_the_first_at(120_000)
        .start()
        .await
        .unwrap();
    let (reports, mut seen) = mpsc::unbounded_channel::<Fetched>();
    let (url, part) = (host.url("m"), dir.part());
    let running = tokio::spawn(async move {
        let client = client().unwrap();
        fetch(&client, &url, &part, 300_000, |fetched| {
            let _ = reports.send(fetched);
        })
        .await
    });

    let mut arrived = 0;
    while arrived < 120_000 {
        arrived = std::fs::metadata(dir.part()).map_or(0, |part| part.len());
        if arrived < 120_000 {
            seen.recv().await.unwrap();
        }
    }
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    assert_eq!(std::fs::read(dir.part()).unwrap(), &body[..120_000]);

    fetch(
        &client().unwrap(),
        &host.url("m"),
        &dir.part(),
        300_000,
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read(dir.part()).unwrap(), body);
    assert_eq!(host.starts(), [0, 120_000]);
}

#[tokio::test]
async fn a_host_that_does_not_continue_a_part_gives_the_file_from_its_start() {
    let dir = Dir::new("no-ranges");
    let body = file(50_000);
    let host = HostPlan::of(body.clone())
        .without_ranges()
        .start()
        .await
        .unwrap();
    std::fs::write(dir.part(), b"an old part of another file").unwrap();

    fetch(
        &client().unwrap(),
        &host.url("m"),
        &dir.part(),
        50_000,
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read(dir.part()).unwrap(), body);
}

#[tokio::test]
async fn a_part_that_is_whole_already_asks_the_host_for_nothing() {
    let dir = Dir::new("already");
    let body = file(1000);
    let host = HostPlan::of(body.clone()).start().await.unwrap();
    std::fs::write(dir.part(), &body).unwrap();

    fetch(
        &client().unwrap(),
        &host.url("m"),
        &dir.part(),
        1000,
        |_| {},
    )
    .await
    .unwrap();

    assert!(host.starts().is_empty());
}

#[tokio::test]
async fn a_host_that_refuses_gives_its_status_and_no_bytes() {
    let dir = Dir::new("refused");
    let host = HostPlan::of(file(10)).status(403).start().await.unwrap();

    let refused = fetch(&client().unwrap(), &host.url("m"), &dir.part(), 10, |_| {}).await;

    assert!(matches!(
        refused,
        Err(DownloadError::Refused { status: 403 })
    ));
    assert!(!dir.part().exists());
}

#[tokio::test]
async fn a_file_longer_than_the_list_says_is_deleted() {
    let dir = Dir::new("longer");
    let host = HostPlan::of(file(5000)).start().await.unwrap();

    let refused = fetch(
        &client().unwrap(),
        &host.url("m"),
        &dir.part(),
        4000,
        |_| {},
    )
    .await;

    assert!(matches!(refused, Err(DownloadError::NotTheFile)));
    assert!(!dir.part().exists());
}

#[tokio::test]
async fn a_file_shorter_than_the_list_says_is_a_cut_download() {
    let dir = Dir::new("shorter");
    let host = HostPlan::of(file(3000)).start().await.unwrap();

    let cut = fetch(
        &client().unwrap(),
        &host.url("m"),
        &dir.part(),
        4000,
        |_| {},
    )
    .await;

    assert!(matches!(cut, Err(DownloadError::Cut)));
    assert_eq!(std::fs::metadata(dir.part()).unwrap().len(), 3000);
}

#[tokio::test]
async fn a_host_that_is_not_there_is_a_cut_download() {
    let dir = Dir::new("nobody");
    let host = HostPlan::of(file(10)).start().await.unwrap();
    let url = host.url("m");
    drop(host);
    tokio::task::yield_now().await;

    let cut = fetch(&client().unwrap(), &url, &dir.part(), 10, |_| {}).await;

    assert!(matches!(cut, Err(DownloadError::Cut)));
}
