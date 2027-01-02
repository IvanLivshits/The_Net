use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

/// A small host for the tests of a download. It listens on 127.0.0.1 and gives one file.
/// It exists only in a debug build.
pub struct Host {
    address: SocketAddr,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

struct Shared {
    body: Vec<u8>,
    first: First,
    status: Option<u16>,
    ranges: bool,
    connections: AtomicUsize,
    starts: Mutex<Vec<u64>>,
}

#[derive(Clone, Copy)]
enum First {
    Whole,
    CutAt(usize),
    HoldAt(usize),
}

/// What a [`Host`] does. The default gives the whole file and continues a part.
pub struct HostPlan {
    body: Vec<u8>,
    first: First,
    status: Option<u16>,
    ranges: bool,
}

impl HostPlan {
    /// A host that gives this file.
    pub fn of(body: Vec<u8>) -> Self {
        Self {
            body,
            first: First::Whole,
            status: None,
            ranges: true,
        }
    }

    /// The first connection ends after this count of bytes of the file.
    pub fn cut_the_first_at(mut self, bytes: usize) -> Self {
        self.first = First::CutAt(bytes);
        self
    }

    /// The first connection gives this count of bytes of the file and then stays silent
    /// until the client closes it.
    pub fn hold_the_first_at(mut self, bytes: usize) -> Self {
        self.first = First::HoldAt(bytes);
        self
    }

    /// The host answers each request with this status and no file.
    pub fn status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    /// The host does not continue a part: it gives the whole file each time.
    pub fn without_ranges(mut self) -> Self {
        self.ranges = false;
        self
    }

    /// Starts the host.
    pub async fn start(self) -> std::io::Result<Host> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared {
            body: self.body,
            first: self.first,
            status: self.status,
            ranges: self.ranges,
            connections: AtomicUsize::new(0),
            starts: Mutex::new(Vec::new()),
        });
        let task = tokio::spawn(accept(listener, shared.clone()));
        Ok(Host {
            address,
            shared,
            task,
        })
    }
}

impl Host {
    /// The address of a file on this host.
    pub fn url(&self, file: &str) -> String {
        format!("http://{}/{file}", self.address)
    }

    /// The first byte that each request asked for, in the order of the requests.
    pub fn starts(&self) -> Vec<u64> {
        self.shared
            .starts
            .lock()
            .map(|starts| starts.clone())
            .unwrap_or_default()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(answer(stream, shared.clone()));
    }
}

async fn answer(mut stream: TcpStream, shared: Arc<Shared>) -> Option<()> {
    let head = head(&mut stream).await?;
    let asked = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("range: bytes=")
                .map(str::to_string)
        })
        .and_then(|range| {
            range
                .trim()
                .strip_suffix('-')
                .and_then(|start| start.parse().ok())
        });
    let first = shared.connections.fetch_add(1, Ordering::SeqCst) == 0;
    shared.starts.lock().ok()?.push(asked.unwrap_or(0));
    if let Some(status) = shared.status {
        let reply =
            format!("HTTP/1.1 {status} No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        stream.write_all(reply.as_bytes()).await.ok()?;
        return stream.shutdown().await.ok();
    }
    let start = asked.filter(|_| shared.ranges);
    let whole = shared.body.len();
    let rest = shared
        .body
        .get(usize::try_from(start.unwrap_or(0)).ok()?..)?;
    let line = match start {
        Some(start) => format!(
            "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes {start}-{}/{whole}\r\n",
            whole.saturating_sub(1)
        ),
        None => "HTTP/1.1 200 OK\r\n".to_string(),
    };
    let reply = format!(
        "{line}content-length: {}\r\nconnection: close\r\n\r\n",
        rest.len()
    );
    stream.write_all(reply.as_bytes()).await.ok()?;
    match shared.first {
        First::CutAt(bytes) if first => {
            stream.write_all(rest.get(..bytes)?).await.ok()?;
        }
        First::HoldAt(bytes) if first => {
            stream.write_all(rest.get(..bytes)?).await.ok()?;
            stream.flush().await.ok()?;
            let mut sink = [0_u8; 64];
            while stream.read(&mut sink).await.ok()? > 0 {}
        }
        _ => stream.write_all(rest).await.ok()?,
    }
    stream.shutdown().await.ok()
}

async fn head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut block = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut block).await.ok()?;
        if read == 0 {
            return None;
        }
        head.extend_from_slice(block.get(..read)?);
    }
    String::from_utf8(head).ok()
}
