use std::{
    future::Future,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use iroh::{
    Endpoint,
    endpoint::{Builder, Connection, QuicTransportConfig, RecvStream, SendStream, presets::Preset},
};
use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinSet,
};

use crate::{
    error::{Error, Result},
    event::Route,
    id::NodeId,
    paths::{current_route, current_rtt},
    person::PersonId,
    ping::PEER_TIMEOUT,
    probe::Closing,
    registry::Entry,
    service::CALL,
};

pub(crate) const OFFER: u8 = 0x01;
pub(crate) const RINGING: u8 = 0x02;
pub(crate) const ACCEPT: u8 = 0x03;
pub(crate) const DECLINE: u8 = 0x04;
pub(crate) const BUSY: u8 = 0x05;
pub(crate) const HANGUP: u8 = 0x06;

pub(crate) const ENDED: u8 = 0x01;
pub(crate) const ELSEWHERE: u8 = 0x02;
pub(crate) const NO_ANSWER: u8 = 0x03;
pub(crate) const TOO_SOON: u8 = 0x04;

#[cfg(not(test))]
pub(crate) const RING: Duration = Duration::from_secs(45);
#[cfg(test)]
pub(crate) const RING: Duration = Duration::from_millis(1500);
#[cfg(not(test))]
pub(crate) const QUIET: Duration = Duration::from_secs(10);
#[cfg(test)]
pub(crate) const QUIET: Duration = Duration::from_millis(800);
#[cfg(not(test))]
pub(crate) const SILENCE: Duration = Duration::from_secs(10);
#[cfg(test)]
pub(crate) const SILENCE: Duration = Duration::from_millis(1500);
#[cfg(not(test))]
const ALIVE: Duration = Duration::from_secs(1);
#[cfg(test)]
const ALIVE: Duration = Duration::from_millis(200);
#[cfg(not(test))]
pub(crate) const CONNECT: Duration = Duration::from_secs(10);
#[cfg(test)]
pub(crate) const CONNECT: Duration = Duration::from_secs(3);
const FAREWELL: Duration = Duration::from_secs(1);
const QUEUE: usize = 50;
pub(crate) const FRAMES_OF_200_MS: usize = 20;
pub(crate) const SOUND_FRAME: usize = 40;
const HEAD: usize = 5;
pub(crate) const QUEUE_COST: usize = 32;
pub(crate) const QUEUED: usize = FRAMES_OF_200_MS * (HEAD + SOUND_FRAME + QUEUE_COST);
const WAITING: usize = 4;
const EARLY: usize = 4096;

pub(crate) type Still = Arc<dyn Fn() -> Option<CallEnd> + Send + Sync>;

/// Why a call ended, or why it did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallEnd {
    /// The friend declined the call.
    Declined,
    /// Each device of the friend that answered is in another call.
    Busy,
    /// A device of the friend rang, and nobody answered in 45 seconds.
    NoAnswer,
    /// This device rang, and the person did not answer in 45 seconds.
    Missed,
    /// No device of the friend could be reached, or none takes calls now.
    Unreachable,
    /// The friend did not take a call of this person less than 10 seconds ago.
    TooSoon,
    /// The friend stopped the call before this device answered.
    Cancelled,
    /// Another device of the person answered the call.
    Elsewhere,
    /// The person on this device ended the call.
    HungUp,
    /// The friend ended the call.
    PeerHungUp,
    /// The connection closed, or the device of the friend was silent for 10 seconds.
    Lost,
    /// The person is no longer a friend.
    NotAFriend,
    /// The friend revoked the device on the other side.
    Revoked,
}

impl CallEnd {
    /// One sentence for the person. It names no command and no button.
    pub fn explain(&self) -> &'static str {
        match self {
            Self::Declined => "The friend declined the call.",
            Self::Busy => "The friend is in another call.",
            Self::NoAnswer => "The friend did not answer.",
            Self::Missed => "You did not answer the call.",
            Self::Unreachable => "No device of the friend could be reached.",
            Self::TooSoon => {
                "The friend did not take the last call. A new call can start in a few seconds."
            }
            Self::Cancelled => "The friend stopped calling.",
            Self::Elsewhere => "The call was answered on another device.",
            Self::HungUp => "You ended the call.",
            Self::PeerHungUp => "The friend ended the call.",
            Self::Lost => "The connection to the friend was lost.",
            Self::NotAFriend => "This person is no longer a friend, so the call ended.",
            Self::Revoked => "The friend revoked the device on the other side, so the call ended.",
        }
    }
}

pub(crate) fn endpoint(preset: impl Preset) -> Builder {
    let transport = QuicTransportConfig::builder()
        .datagram_send_buffer_size(QUEUED)
        .build();
    Endpoint::builder(preset).transport_config(transport)
}

pub(crate) fn datagram(seq: u32, frame: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEAD + frame.len());
    bytes.push(CALL);
    bytes.extend_from_slice(&seq.to_be_bytes());
    bytes.extend_from_slice(frame);
    bytes
}

pub(crate) fn frame_of(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (tag, rest) = bytes.split_first()?;
    let (seq, frame) = rest.split_first_chunk::<4>()?;
    (*tag == CALL && frame.len() <= Call::MAX_FRAME).then_some((u32::from_be_bytes(*seq), frame))
}

async fn say(send: &mut SendStream, bytes: &[u8]) -> bool {
    tokio::time::timeout(PEER_TIMEOUT, send.write_all(bytes))
        .await
        .is_ok_and(|written| written.is_ok())
}

async fn farewell(send: &mut SendStream, bytes: &[u8]) {
    if say(send, bytes).await && send.finish().is_ok() {
        let _ = tokio::time::timeout(FAREWELL, send.stopped()).await;
    }
}

async fn kind(recv: &mut RecvStream) -> Option<u8> {
    let mut byte = [0u8; 1];
    recv.read_exact(&mut byte).await.ok()?;
    let [kind] = byte;
    Some(kind)
}

async fn said_goodbye(recv: &mut RecvStream) -> bool {
    let read = tokio::time::timeout(Duration::ZERO, kind(recv)).await;
    read.ok().flatten() == Some(HANGUP)
}

async fn reason(recv: &mut RecvStream) -> Option<u8> {
    tokio::time::timeout(PEER_TIMEOUT, kind(recv))
        .await
        .ok()
        .flatten()
}

async fn forget_early_frames(conn: &Connection) {
    for _ in 0..EARLY {
        let waiting = tokio::time::timeout(Duration::ZERO, conn.read_datagram()).await;
        if !matches!(waiting, Ok(Ok(_))) {
            return;
        }
    }
}

#[derive(Debug, Default)]
struct Board {
    taken: bool,
    with: Option<NodeId>,
    sender: Option<mpsc::Sender<CallRequest>>,
    quiet: Vec<(PersonId, Instant)>,
}

#[derive(Debug, Default)]
pub(crate) struct Switchboard {
    board: Mutex<Board>,
    freed: Notify,
}

#[derive(Debug)]
struct Hold(Arc<Switchboard>);

impl Drop for Hold {
    fn drop(&mut self) {
        {
            let mut board = self.0.board();
            board.taken = false;
            board.with = None;
        }
        self.0.freed.notify_waiters();
    }
}

#[derive(Debug, Clone)]
struct Seat(Arc<Mutex<Option<Hold>>>);

impl Seat {
    fn of(hold: Hold, device: NodeId) -> Self {
        hold.0.board().with = Some(device);
        Self(Arc::new(Mutex::new(Some(hold))))
    }

    fn free(&self) {
        let hold = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        drop(hold);
    }
}

#[derive(Debug)]
struct LeftSeat(Seat);

impl Drop for LeftSeat {
    fn drop(&mut self) {
        self.0.free();
    }
}

struct Ringing {
    hold: Hold,
    decided: oneshot::Receiver<Decision>,
    withdraw: watch::Sender<Option<CallEnd>>,
}

impl Switchboard {
    fn board(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn listen(&self) -> Calls {
        let (sender, requests) = mpsc::channel(WAITING);
        self.board().sender = Some(sender);
        Calls { requests }
    }

    fn hold(self: &Arc<Self>) -> Option<Hold> {
        let mut board = self.board();
        if board.taken {
            return None;
        }
        board.taken = true;
        Some(Hold(self.clone()))
    }

    async fn left_by(&self, device: NodeId) {
        let leaving = async {
            loop {
                let freed = self.freed.notified();
                tokio::pin!(freed);
                freed.as_mut().enable();
                let talks = self.board().with == Some(device);
                if !talks {
                    return;
                }
                freed.await;
            }
        };
        let _ = tokio::time::timeout(FAREWELL, leaving).await;
    }

    fn hush(&self, person: PersonId) {
        let now = Instant::now();
        let mut board = self.board();
        board.quiet.retain(|(_, until)| *until > now);
        board.quiet.push((person, now + QUIET));
    }

    fn ring(
        self: &Arc<Self>,
        person: PersonId,
        device: NodeId,
    ) -> std::result::Result<Ringing, &'static [u8]> {
        let now = Instant::now();
        let mut board = self.board();
        board.quiet.retain(|(_, until)| *until > now);
        if board.quiet.iter().any(|(who, _)| *who == person) {
            return Err(&[HANGUP, TOO_SOON]);
        }
        if board.taken {
            return Err(&[BUSY]);
        }
        let (decide, decided) = oneshot::channel();
        let (withdraw, withdrawn) = watch::channel(None);
        let request = CallRequest {
            person,
            device,
            decide,
            withdrawn,
        };
        let told = board
            .sender
            .as_ref()
            .is_some_and(|sender| sender.try_send(request).is_ok());
        if !told {
            return Err(&[HANGUP, NO_ANSWER]);
        }
        board.taken = true;
        Ok(Ringing {
            hold: Hold(self.clone()),
            decided,
            withdraw,
        })
    }

    pub(crate) async fn answer(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        conn: Connection,
        (person, device): (PersonId, NodeId),
        still: Still,
    ) -> Result<()> {
        let offered = tokio::time::timeout(PEER_TIMEOUT, kind(&mut recv))
            .await
            .map_err(|_| Error::PeerTimeout(PEER_TIMEOUT))?;
        if offered != Some(OFFER) {
            return Ok(());
        }
        self.left_by(device).await;
        let Ringing {
            hold,
            mut decided,
            withdraw,
        } = match self.ring(person, device) {
            Ok(ringing) => ringing,
            Err(reply) => {
                farewell(&mut send, reply).await;
                return Ok(());
            }
        };
        let ringing = tokio::time::sleep(RING);
        tokio::pin!(ringing);
        let mut end = CallEnd::Cancelled;
        let mut rings = say(&mut send, &[RINGING]).await;
        while rings {
            tokio::select! {
                decision = &mut decided => {
                    if let Ok(Decision::Accept(reply)) = decision {
                        forget_early_frames(&conn).await;
                        if say(&mut send, &[ACCEPT]).await {
                            let wire = Wire { conn, send, recv, keep: None };
                            let _ = reply.send(Call::start(wire, hold, (person, device), still));
                            return Ok(());
                        }
                        end = CallEnd::Lost;
                    } else {
                        farewell(&mut send, &[DECLINE]).await;
                        end = CallEnd::Declined;
                    }
                    rings = false;
                }
                kind = kind(&mut recv) => {
                    if kind == Some(HANGUP) && reason(&mut recv).await == Some(ELSEWHERE) {
                        end = CallEnd::Elsewhere;
                    }
                    rings = false;
                }
                datagram = conn.read_datagram() => rings = datagram.is_ok(),
                () = &mut ringing => {
                    farewell(&mut send, &[HANGUP, NO_ANSWER]).await;
                    end = CallEnd::Missed;
                    rings = false;
                }
            }
        }
        self.hush(person);
        drop(hold);
        let _ = withdraw.send(Some(end));
        Ok(())
    }
}

#[derive(Debug)]
enum Decision {
    Accept(oneshot::Sender<Call>),
    Decline,
}

/// The incoming calls of a node: see [`crate::Node::calls`].
#[derive(Debug)]
pub struct Calls {
    requests: mpsc::Receiver<CallRequest>,
}

impl Calls {
    /// Waits for the next call. `None` means that a later [`crate::Node::calls`] took the
    /// calls over, or that the node closed.
    pub async fn next(&mut self) -> Option<CallRequest> {
        self.requests.recv().await
    }
}

/// A call of a friend that rings on this device.
///
/// The friend hears nothing and this device hears nothing before [`CallRequest::accept`].
/// A request that is dropped declines the call.
#[derive(Debug)]
pub struct CallRequest {
    person: PersonId,
    device: NodeId,
    decide: oneshot::Sender<Decision>,
    withdrawn: watch::Receiver<Option<CallEnd>>,
}

impl CallRequest {
    /// The friend who calls.
    pub fn person(&self) -> PersonId {
        self.person
    }

    /// The device of the friend that calls.
    pub fn device(&self) -> NodeId {
        self.device
    }

    /// Takes the call. The error says why the call ended before it started.
    pub async fn accept(mut self) -> std::result::Result<Call, CallEnd> {
        let (reply, call) = oneshot::channel();
        if self.decide.send(Decision::Accept(reply)).is_ok()
            && let Ok(call) = call.await
        {
            return Ok(call);
        }
        Err(ended(&mut self.withdrawn).await)
    }

    /// Declines the call. The friend learns it.
    pub fn decline(self) {
        let _ = self.decide.send(Decision::Decline);
    }

    /// Waits until the call stops ringing with no answer of this device, and says why.
    pub async fn withdrawn(&mut self) -> CallEnd {
        ended(&mut self.withdrawn).await
    }
}

async fn ended(end: &mut watch::Receiver<Option<CallEnd>>) -> CallEnd {
    match end.wait_for(Option::is_some).await {
        Ok(end) => (*end).unwrap_or(CallEnd::Lost),
        Err(_) => CallEnd::Lost,
    }
}

struct Wire {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    keep: Option<(Closing, Entry)>,
}

/// A call with a friend that both sides accepted.
///
/// The node carries the frames of the sound as bytes and knows nothing about them. A frame
/// goes in one datagram: a frame that is lost is not sent again, and frames can arrive out
/// of order. A call that is dropped ends, as with [`Call::hang_up`].
#[derive(Debug)]
pub struct Call {
    person: PersonId,
    device: NodeId,
    sender: CallSender,
    frames: mpsc::Receiver<(u32, Vec<u8>)>,
    end: watch::Receiver<Option<CallEnd>>,
    hang: oneshot::Sender<()>,
    _seat: LeftSeat,
}

/// The sending half of a [`Call`]. It can be cloned and used from another task.
#[derive(Debug, Clone)]
pub struct CallSender {
    conn: Connection,
    seq: Arc<AtomicU32>,
    end: watch::Receiver<Option<CallEnd>>,
    #[cfg(debug_assertions)]
    lost: Arc<std::sync::atomic::AtomicU8>,
}

impl CallSender {
    /// Sends one frame of sound to the friend, with the next sequence number.
    ///
    /// A frame is 1 to [`Call::MAX_FRAME`] bytes. After the call ended the error is
    /// [`Error::CallEnded`].
    pub fn send(&self, frame: &[u8]) -> Result<()> {
        if frame.is_empty() || frame.len() > Call::MAX_FRAME {
            return Err(Error::CallFrameSize { size: frame.len() });
        }
        if self.end.borrow().is_some() {
            return Err(Error::CallEnded);
        }
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        #[cfg(debug_assertions)]
        if loses(seq, self.lost.load(Ordering::SeqCst)) {
            return Ok(());
        }
        self.conn
            .send_datagram(datagram(seq, frame).into())
            .map_err(|_| Error::CallEnded)
    }

    /// Drops the given share of the frames before they are sent, in percent. Only for the
    /// checks of a call with loss.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn lose(&self, percent: u8) {
        self.lost.store(percent, Ordering::SeqCst);
    }
}

#[cfg(debug_assertions)]
fn loses(seq: u32, percent: u8) -> bool {
    percent > 0 && (seq.wrapping_mul(2_654_435_761) >> 16) % 100 < u32::from(percent)
}

impl Call {
    /// The longest frame of sound, in bytes.
    pub const MAX_FRAME: usize = 1000;

    fn start(wire: Wire, hold: Hold, (person, device): (PersonId, NodeId), still: Still) -> Self {
        let (heard, frames) = mpsc::channel(QUEUE);
        let (hang, hung) = oneshot::channel();
        let (ending, end) = watch::channel(None);
        let sender = CallSender {
            conn: wire.conn.clone(),
            seq: Arc::default(),
            end: end.clone(),
            #[cfg(debug_assertions)]
            lost: Arc::default(),
        };
        let seat = Seat::of(hold, device);
        let known = seat.clone();
        tokio::spawn(run(wire, heard, hung, still, move |end| {
            known.free();
            let _ = ending.send(Some(end));
        }));
        Self {
            person,
            device,
            sender,
            frames,
            end,
            hang,
            _seat: LeftSeat(seat),
        }
    }

    /// The friend on the other side.
    pub fn person(&self) -> PersonId {
        self.person
    }

    /// The device of the friend on the other side.
    pub fn device(&self) -> NodeId {
        self.device
    }

    /// The half that sends the frames of this device.
    pub fn sender(&self) -> CallSender {
        self.sender.clone()
    }

    /// Waits for the next frame of the friend: its sequence number and its bytes. `None`
    /// means that the call ended: nothing is given after that, and [`Call::end`] says why.
    ///
    /// The node keeps at most 50 frames that were not read, and drops the newer ones.
    pub async fn recv(&mut self) -> Option<(u32, Vec<u8>)> {
        tokio::select! {
            biased;
            _ = ended(&mut self.end) => None,
            frame = self.frames.recv() => match frame {
                Some(frame) => Some(frame),
                None => {
                    ended(&mut self.end).await;
                    None
                }
            },
        }
    }

    /// Why the call ended, or `None` while it goes on.
    pub fn end(&self) -> Option<CallEnd> {
        *self.end.borrow()
    }

    /// The route that the sound takes right now, if one is selected.
    pub fn route(&self) -> Option<Route> {
        current_route(&self.sender.conn)
    }

    /// The time of a round trip on the route that the sound takes right now.
    pub fn rtt(&self) -> Option<Duration> {
        current_rtt(&self.sender.conn)
    }

    /// Ends the call. The friend learns it. Dropping the call does the same.
    pub fn hang_up(self) {
        let _ = self.hang.send(());
    }
}

async fn run(
    mut wire: Wire,
    heard: mpsc::Sender<(u32, Vec<u8>)>,
    mut hung: oneshot::Receiver<()>,
    still: Still,
    known: impl FnOnce(CallEnd),
) {
    let lost = || still().unwrap_or(CallEnd::Lost);
    let mut alive = tokio::time::interval(ALIVE);
    let mut last = Instant::now();
    let end = loop {
        tokio::select! {
            _ = &mut hung => break CallEnd::HungUp,
            kind = kind(&mut wire.recv) => {
                break if kind == Some(HANGUP) { CallEnd::PeerHungUp } else { lost() };
            }
            datagram = wire.conn.read_datagram() => {
                let Ok(bytes) = datagram else {
                    break if said_goodbye(&mut wire.recv).await { CallEnd::PeerHungUp } else { lost() };
                };
                if let Some((seq, frame)) = frame_of(&bytes) {
                    last = Instant::now();
                    if !frame.is_empty() {
                        let _ = heard.try_send((seq, frame.to_vec()));
                    }
                }
            }
            _ = alive.tick() => {
                if let Some(end) = still() {
                    break end;
                }
                if last.elapsed() > SILENCE {
                    break CallEnd::Lost;
                }
                let _ = wire.conn.send_datagram(datagram(0, &[]).into());
            }
        }
    };
    known(end);
    if end == CallEnd::HungUp {
        farewell(&mut wire.send, &[HANGUP, ENDED]).await;
    }
    drop(wire.keep.take());
}

enum Leg {
    Accepted(Box<Wire>, NodeId),
    Declined,
    Busy,
    TooSoon,
    Rang,
    Unreachable,
}

#[derive(Default)]
struct Seen {
    rang: bool,
    busy: bool,
    too_soon: bool,
}

impl Seen {
    fn note(&mut self, leg: &Leg) {
        match leg {
            Leg::Rang => self.rang = true,
            Leg::Busy => self.busy = true,
            Leg::TooSoon => self.too_soon = true,
            _ => {}
        }
    }

    fn end(&self) -> CallEnd {
        match (self.rang, self.busy, self.too_soon) {
            (true, _, _) => CallEnd::NoAnswer,
            (_, true, _) => CallEnd::Busy,
            (_, _, true) => CallEnd::TooSoon,
            _ => CallEnd::Unreachable,
        }
    }
}

pub(crate) async fn place<F, Fut>(
    board: &Arc<Switchboard>,
    person: PersonId,
    devices: &[NodeId],
    still: impl Fn(NodeId) -> Still,
    dial: F,
) -> Result<std::result::Result<Call, CallEnd>>
where
    F: Fn(NodeId) -> Fut,
    Fut: Future<Output = Option<(Closing, Entry)>> + Send + 'static,
{
    let hold = board.hold().ok_or(Error::InACall)?;
    let (stop, stopped) = watch::channel(None);
    let mut legs = JoinSet::new();
    for device in devices {
        legs.spawn(leg(dial(*device), *device, stopped.clone()));
    }
    let deadline = tokio::time::Instant::now() + CONNECT + RING;
    let mut seen = Seen::default();
    let outcome = loop {
        match tokio::time::timeout_at(deadline, legs.join_next()).await {
            Err(_) => break Err(CallEnd::NoAnswer),
            Ok(None) => break Err(seen.end()),
            Ok(Some(Ok(Leg::Accepted(wire, device)))) => break Ok((wire, device)),
            Ok(Some(Ok(Leg::Declined))) => break Err(CallEnd::Declined),
            Ok(Some(Ok(leg))) => seen.note(&leg),
            Ok(Some(Err(_))) => {}
        }
    };
    let said = match outcome {
        Err(CallEnd::NoAnswer) => ENDED,
        _ => ELSEWHERE,
    };
    let _ = stop.send(Some(said));
    let _ = tokio::time::timeout(FAREWELL, async {
        while legs.join_next().await.is_some() {}
    })
    .await;
    Ok(outcome.map(|(wire, device)| Call::start(*wire, hold, (person, device), still(device))))
}

async fn leg<Fut>(dialing: Fut, device: NodeId, mut stop: watch::Receiver<Option<u8>>) -> Leg
where
    Fut: Future<Output = Option<(Closing, Entry)>>,
{
    let Some((closing, entry)) = dialing.await else {
        return Leg::Unreachable;
    };
    let conn = closing.0.clone();
    let offering = async {
        let (mut send, recv) = conn.open_bi().await.ok()?;
        send.write_all(&[CALL, OFFER]).await.ok()?;
        Some((send, recv))
    };
    let offered = tokio::time::timeout(PEER_TIMEOUT, offering).await;
    let Some((mut send, mut recv)) = offered.ok().flatten() else {
        return Leg::Unreachable;
    };
    match reason(&mut recv).await {
        Some(RINGING) => {}
        Some(BUSY) => return Leg::Busy,
        Some(HANGUP) if reason(&mut recv).await == Some(TOO_SOON) => return Leg::TooSoon,
        _ => return Leg::Unreachable,
    }
    loop {
        tokio::select! {
            changed = stop.changed() => {
                let said = *stop.borrow();
                if let Some(said) = said {
                    farewell(&mut send, &[HANGUP, said]).await;
                }
                if said.is_some() || changed.is_err() {
                    return Leg::Rang;
                }
            }
            kind = kind(&mut recv) => {
                return match kind {
                    Some(ACCEPT) => {
                        let keep = Some((closing, entry));
                        Leg::Accepted(Box::new(Wire { conn, send, recv, keep }), device)
                    }
                    Some(DECLINE) => Leg::Declined,
                    _ => Leg::Rang,
                };
            }
        }
    }
}

pub(crate) mod microphone;
#[cfg(test)]
mod tests;
