use std::{
    io::SeekFrom,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use reqwest::{Client, Response, StatusCode, header};
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncSeekExt, AsyncWriteExt},
};

const CONNECT_LIMIT: Duration = Duration::from_secs(20);
const SILENCE_LIMIT: Duration = Duration::from_secs(30);
const SPEED_WINDOW: Duration = Duration::from_secs(1);

/// Why a download did not bring the whole file.
#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// The host answered with a status that gives no file.
    #[error("the host answered with the status {status}")]
    Refused {
        /// The status of the answer.
        status: u16,
    },
    /// The host or the network ended the connection before the last byte, or was silent for
    /// too long. The part that arrived is kept.
    #[error("the connection ended before the file was complete")]
    Cut,
    /// The host sent something that cannot be the file. The part was deleted.
    #[error("the host sent something that is not the file")]
    NotTheFile,
    /// The part file could not be written.
    #[error("{} could not be written: {source}", .path.display())]
    File {
        /// The part file.
        path: PathBuf,
        /// The error of the system.
        source: std::io::Error,
    },
    /// The client could not be built on this machine.
    #[error("the client of the download could not start: {0}")]
    Client(String),
}

/// How far a download is, as [`fetch`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fetched {
    /// The bytes that are in the part file.
    pub bytes: u64,
    /// The bytes that arrived in the last second.
    pub per_second: u64,
}

/// The client of a download. It checks the certificate of a host with the certificate store
/// of the system.
pub fn client() -> Result<Client, DownloadError> {
    let failed = |error: &dyn std::fmt::Display| DownloadError::Client(error.to_string());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .map_err(|error| failed(&error))?;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| failed(&error))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Client::builder()
        .tls_backend_preconfigured(tls)
        .connect_timeout(CONNECT_LIMIT)
        .read_timeout(SILENCE_LIMIT)
        .build()
        .map_err(|error| failed(&error))
}

/// Fetches a file of `total` bytes from `url` into the part file.
///
/// A part file that is there already is continued from its end. The function reports each
/// block, and it sends the block to the disk before that, so a caller can drop the future at any moment:
/// the part file keeps what arrived, and the next call goes on from there.
pub async fn fetch(
    client: &Client,
    url: &str,
    part: &Path,
    total: u64,
    mut report: impl FnMut(Fetched),
) -> Result<(), DownloadError> {
    let failed = |source| DownloadError::File {
        path: part.to_path_buf(),
        source,
    };
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(part)
        .await
        .map_err(failed)?;
    let mut have = file.seek(SeekFrom::End(0)).await.map_err(failed)?;
    if have > total {
        have = restart(&mut file).await.map_err(failed)?;
    }
    if have == total {
        return Ok(());
    }
    let mut request = client.get(url);
    if have > 0 {
        request = request.header(header::RANGE, format!("bytes={have}-"));
    }
    let mut response = request.send().await.map_err(|_| DownloadError::Cut)?;
    match response.status() {
        StatusCode::PARTIAL_CONTENT if continues_at(&response, have) => {}
        StatusCode::OK if have == 0 => {}
        StatusCode::OK => have = restart(&mut file).await.map_err(failed)?,
        StatusCode::PARTIAL_CONTENT => return Err(not_the_file(file, part).await),
        status => {
            if have == 0 {
                drop(file);
                let _ = tokio::fs::remove_file(part).await;
            }
            return Err(DownloadError::Refused {
                status: status.as_u16(),
            });
        }
    }
    let mut speed = Speed::new();
    loop {
        let block = match response.chunk().await {
            Ok(Some(block)) => block,
            Ok(None) => break,
            Err(_) => return Err(DownloadError::Cut),
        };
        have += block.len() as u64;
        if have > total {
            return Err(not_the_file(file, part).await);
        }
        file.write_all(&block).await.map_err(failed)?;
        file.flush().await.map_err(failed)?;
        report(Fetched {
            bytes: have,
            per_second: speed.add(block.len() as u64),
        });
    }
    if have == total {
        Ok(())
    } else {
        Err(DownloadError::Cut)
    }
}

fn continues_at(response: &Response, have: u64) -> bool {
    response
        .headers()
        .get(header::CONTENT_RANGE)
        .and_then(|range| range.to_str().ok())
        .and_then(|range| range.strip_prefix("bytes "))
        .and_then(|range| range.split_once('-'))
        .is_some_and(|(start, _)| start.parse() == Ok(have))
}

async fn restart(file: &mut File) -> std::io::Result<u64> {
    file.set_len(0).await?;
    file.seek(SeekFrom::Start(0)).await
}

async fn not_the_file(file: File, part: &Path) -> DownloadError {
    drop(file);
    match tokio::fs::remove_file(part).await {
        Ok(()) => DownloadError::NotTheFile,
        Err(source) => DownloadError::File {
            path: part.to_path_buf(),
            source,
        },
    }
}

struct Speed {
    window: Instant,
    in_window: u64,
    per_second: u64,
}

impl Speed {
    fn new() -> Self {
        Self {
            window: Instant::now(),
            in_window: 0,
            per_second: 0,
        }
    }

    fn add(&mut self, bytes: u64) -> u64 {
        self.in_window += bytes;
        let now = Instant::now();
        let passed = now.duration_since(self.window);
        if passed >= SPEED_WINDOW {
            let millis = u64::try_from(passed.as_millis()).unwrap_or(u64::MAX).max(1);
            self.per_second = self.in_window.saturating_mul(1000) / millis;
            self.window = now;
            self.in_window = 0;
        }
        self.per_second
    }
}

#[cfg(test)]
mod tests;
