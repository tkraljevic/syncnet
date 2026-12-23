use crate::{
    identity::public_key_to_base64,
    tls::{TlsAuthError, handshake_pairing_client, handshake_pairing_server},
    wire::{
        conversation_v1::{ConversationV1Error, read_line_bytes},
        frame::{FrameError, read_frame_async, write_frame_async},
        go_bytes,
        go_json::to_go_json_vec,
        go_object::{self, Field, Kind, Schema, go_struct},
        go_raw::{RawJson, keep_null},
        go_text,
    },
};
use ed25519_dalek::SigningKey;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    runtime::Handle,
    sync::oneshot,
    time::timeout,
};
use tokio_rustls::{client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream};

pub const SAS_NONCE_LEN: usize = 32;
pub const SAS_VERSION: i64 = 2;
pub const MAX_HELLO_LEN: usize = 64 * 1024;
pub const MAX_SAS_MSG_LEN: usize = 4 * 1024;
pub const MAX_CONFIRM_LEN: usize = 1024 * 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the side that hands over a payload listens, before composing it, for whether the
/// other side has gone. After its own confirmation the other side sends nothing more.
const PEER_CHECK: Duration = Duration::from_millis(200);
/// How long that side waits after its answer for the other side to close the connection,
/// which the other side does as soon as it has read the answer.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Key in [`PairIdentity::meta`] with which a caller announces that it may admit members,
/// and so waits for the other side ([`PendingPairing::waits_for_peer`]). A listener does not
/// announce it: whoever connects gets its hello. The announcement is a claim and grants
/// nothing; older releases ignore it.
pub const META_ADMITS: &str = "prima";

pub fn compute_sas_commit(protocol: &str, nonce: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(protocol.as_bytes());
    h.update(b"-pair-commit-v2|");
    h.update(nonce);
    h.finalize().into()
}

pub fn verify_sas_commit(protocol: &str, revealed_nonce: &[u8], expected_commit: &[u8]) -> bool {
    if revealed_nonce.len() != SAS_NONCE_LEN || expected_commit.len() != 32 {
        return false;
    }
    let actual = compute_sas_commit(protocol, revealed_nonce);
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected_commit.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn compute_sas_code(
    protocol: &str,
    pub_a: &[u8; 32],
    pub_b: &[u8; 32],
    caller_nonce: &[u8; SAS_NONCE_LEN],
    listener_nonce: &[u8; SAS_NONCE_LEN],
) -> String {
    let (x, y) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut h = Sha256::new();
    h.update(protocol.as_bytes());
    h.update(b"-pair-v2|");
    h.update(x);
    h.update(y);
    h.update(caller_nonce);
    h.update(listener_nonce);
    let sum = h.finalize();
    let n = u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]]) % 1_000_000;
    format!("{n:06}")
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairIdentity {
    pub protocol: String,
    pub device_id: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
}

impl PairIdentity {
    pub fn to_hello(&self) -> PairHello {
        let name = if self.name.trim().is_empty() {
            "device".to_owned()
        } else {
            self.name.clone()
        };
        PairHello {
            protocol: self.protocol.clone(),
            device_id: self.device_id.clone(),
            name,
            version: self.version.clone(),
            meta: self.meta.clone(),
            sas: SAS_VERSION,
        }
    }
}

/// Read as Go reads its hello (see [`crate::wire::go_object`]): any field may be missing
/// (empty), and `sas` is Go's `int`, any 64-bit integer. What is checked after reading
/// (protocol, `sas`) is checked as in Go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(remote = "Self")]
pub struct PairHello {
    #[serde(default)]
    pub protocol: String,
    #[serde(rename = "deviceId", default)]
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(
        default,
        deserialize_with = "go_object::map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub meta: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sas: i64,
}

const HELLO_SCHEMA: Schema = Schema {
    fields: &[
        Field::value("protocol"),
        Field::value("deviceId"),
        Field::value("name"),
        Field::value("version"),
        Field::new("meta", Kind::Map),
        Field::int("sas"),
    ],
    baseline: &[],
};
go_struct!(PairHello, HELLO_SCHEMA);

/// Read as Go reads the code-agreement message (see [`crate::wire::go_object`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(remote = "Self")]
pub struct SasWireMessage {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "go_bytes::opt"
    )]
    pub obveza: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "go_bytes::opt"
    )]
    pub broj: Option<Vec<u8>>,
}

pub(crate) const SAS_SCHEMA: Schema = Schema {
    fields: &[Field::bytes("obveza"), Field::bytes("broj")],
    baseline: &[],
};
go_struct!(SasWireMessage, SAS_SCHEMA);

/// Read as Go reads its confirmation: `payload` is kept as it came ([`RawJson`], Go's
/// `json.RawMessage`), `null` too, with no limit of its own on depth beyond Go's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(remote = "Self")]
pub struct PairConfirm {
    #[serde(default)]
    pub approved: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "keep_null"
    )]
    pub payload: Option<RawJson>,
}

const CONFIRM_SCHEMA: Schema = Schema {
    fields: &[Field::value("approved"), Field::new("payload", Kind::Raw)],
    baseline: &[],
};
go_struct!(PairConfirm, CONFIRM_SCHEMA);

/// The outcome of a pairing. `payload` is what the other side handed over, as it came
/// (Go's `json.RawMessage`); [`RawJson::parse`] reads it as Go would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairFinishResult {
    pub approved: bool,
    pub payload: Option<RawJson>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    NotAPeer(String),
    PeerNotWaitingToPair,
    WrongProtocol {
        peer: String,
        expected: String,
    },
    LegacySasUnsupported,
    InvalidCommit,
    SelfPairing,
    PeerDisconnectedBeforeConfirm(String),
    /// `finish_after_peer`: the payload was composed, but the other side left before the
    /// answer or did not close the connection after it. The payload may not have arrived.
    AnswerNotAcknowledged(String),
    Serialization(String),
    Frame(FrameError),
    Tls(TlsAuthError),
    Io(String),
    /// A pairing already waits for a decision, or a call to the same address is under way.
    AlreadyPairing,
    /// The call was replaced by a new wait or a new call before it finished.
    Superseded,
    /// `PairingSessionSlot::take_pending`: no pairing waits for a decision.
    NoPendingPairing,
    /// `PairingSessionSlot::take_pending`: the code the person saw is not the code of the
    /// pairing that waits. That pairing keeps waiting.
    OtherCode,
    /// `finish_after_peer` on a side that must not wait (`waits_for_peer`): in this pairing
    /// only the other side may admit members. The other side was told that the pairing is
    /// refused.
    MustNotWait,
    /// `finish_after_peer`: the application could not put its payload together. The other
    /// side was told that the pairing is refused.
    Application(String),
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAPeer(m) => write!(f, "TLS handshake failed: {m}"),
            Self::PeerNotWaitingToPair => write!(f, "peer is not waiting to pair"),
            Self::WrongProtocol { peer, expected } => {
                write!(f, "protocol mismatch: peer={peer}, expected={expected}")
            }
            Self::LegacySasUnsupported => write!(f, "legacy SAS without commit is unsupported"),
            Self::InvalidCommit => write!(f, "invalid SAS commit"),
            Self::SelfPairing => write!(f, "cannot pair with self"),
            Self::PeerDisconnectedBeforeConfirm(m) => {
                write!(f, "peer disconnected before confirmation: {m}")
            }
            Self::AnswerNotAcknowledged(m) => {
                write!(f, "it is not known whether the answer arrived: {m}")
            }
            Self::Serialization(m) => write!(f, "pairing serialization error: {m}"),
            Self::Frame(e) => write!(f, "{e}"),
            Self::Tls(e) => write!(f, "{e}"),
            Self::Io(m) => write!(f, "pairing I/O error: {m}"),
            Self::AlreadyPairing => write!(f, "pairing is already in progress"),
            Self::Superseded => write!(f, "pairing was interrupted in the meantime"),
            Self::NoPendingPairing => write!(f, "no pairing waits for a decision"),
            Self::OtherCode => write!(f, "the code is not the code of the waiting pairing"),
            Self::MustNotWait => {
                write!(f, "in this pairing only the other side may admit members")
            }
            Self::Application(m) => write!(f, "pairing was not completed: {m}"),
        }
    }
}

impl std::error::Error for PairingError {}

impl From<TlsAuthError> for PairingError {
    fn from(err: TlsAuthError) -> Self {
        match err {
            TlsAuthError::NotAPeer(m) => Self::NotAPeer(m),
            TlsAuthError::WrongProtocol { peer, expected } => {
                Self::WrongProtocol { peer, expected }
            }
            other => Self::Tls(other),
        }
    }
}

impl From<FrameError> for PairingError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

async fn write_pairing_msg<S>(
    stream: &mut S,
    bytes: &[u8],
    max_len: usize,
    line_json: bool,
) -> Result<(), PairingError>
where
    S: AsyncWrite + Unpin,
{
    if !line_json {
        write_frame_async(stream, bytes, max_len).await?;
        return Ok(());
    }
    if bytes.len() + 1 > max_len {
        return Err(PairingError::Frame(FrameError::TooLarge {
            len: bytes.len() + 1,
            max: max_len,
        }));
    }
    stream
        .write_all(bytes)
        .await
        .map_err(|e| PairingError::Io(e.to_string()))?;
    stream
        .write_all(b"\n")
        .await
        .map_err(|e| PairingError::Io(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| PairingError::Io(e.to_string()))
}

async fn read_pairing_msg<S>(
    stream: &mut S,
    max_len: usize,
    line_json: bool,
) -> Result<Vec<u8>, PairingError>
where
    S: AsyncRead + Unpin,
{
    if !line_json {
        return match read_frame_async(stream, max_len).await {
            Ok(bytes) => Ok(bytes),
            Err(FrameError::Io(msg))
                if msg.contains("early eof") || msg.contains("unexpected end of file") =>
            {
                Err(PairingError::PeerNotWaitingToPair)
            }
            Err(e) => Err(PairingError::Frame(e)),
        };
    }
    match read_line_bytes(stream, max_len).await {
        Ok(bytes) => Ok(bytes),
        Err(ConversationV1Error::UnexpectedEof) => Err(PairingError::PeerNotWaitingToPair),
        Err(ConversationV1Error::TooLarge { limit }) => {
            Err(PairingError::Frame(FrameError::TooLarge {
                len: limit,
                max: limit,
            }))
        }
        Err(e) => Err(PairingError::Io(e.to_string())),
    }
}

pub async fn exchange_hello_async<S>(
    stream: &mut S,
    identity: &PairIdentity,
) -> Result<PairHello, PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    exchange_hello_mode(stream, identity, false).await
}

async fn exchange_hello_mode<S>(
    stream: &mut S,
    identity: &PairIdentity,
    line_json: bool,
) -> Result<PairHello, PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let our_hello = identity.to_hello();
    let encoded =
        serde_json::to_vec(&our_hello).map_err(|e| PairingError::Serialization(e.to_string()))?;
    write_pairing_msg(stream, &encoded, MAX_HELLO_LEN, line_json).await?;

    let raw = read_pairing_msg(stream, MAX_HELLO_LEN, line_json).await?;

    let peer: PairHello = go_text::from_slice(&raw)
        .map_err(|e| PairingError::Serialization(format!("peer hello parse error: {e}")))?;
    if peer.protocol != identity.protocol {
        return Err(PairingError::WrongProtocol {
            peer: peer.protocol,
            expected: identity.protocol.clone(),
        });
    }
    if peer.sas < SAS_VERSION {
        return Err(PairingError::LegacySasUnsupported);
    }
    Ok(peer)
}

pub async fn negotiate_sas_caller_async<S>(
    stream: &mut S,
    protocol: &str,
    caller_nonce: &[u8; SAS_NONCE_LEN],
) -> Result<[u8; SAS_NONCE_LEN], PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_sas_caller_mode(stream, protocol, caller_nonce, false).await
}

async fn negotiate_sas_caller_mode<S>(
    stream: &mut S,
    protocol: &str,
    caller_nonce: &[u8; SAS_NONCE_LEN],
    line_json: bool,
) -> Result<[u8; SAS_NONCE_LEN], PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let commit = compute_sas_commit(protocol, caller_nonce);
    let step1 = SasWireMessage {
        obveza: Some(commit.to_vec()),
        broj: None,
    };
    let step1_bytes =
        serde_json::to_vec(&step1).map_err(|e| PairingError::Serialization(e.to_string()))?;
    write_pairing_msg(stream, &step1_bytes, MAX_SAS_MSG_LEN, line_json).await?;

    let reply_raw = read_pairing_msg(stream, MAX_SAS_MSG_LEN, line_json).await?;
    let reply: SasWireMessage =
        go_text::from_slice(&reply_raw).map_err(|e| PairingError::Serialization(e.to_string()))?;
    // As in Go, each step looks only at the length of the field it needs; the other one
    // may come along.
    let Some(listener_vec) = reply.broj else {
        return Err(PairingError::InvalidCommit);
    };
    let listener_nonce: [u8; SAS_NONCE_LEN] = listener_vec
        .try_into()
        .map_err(|_| PairingError::InvalidCommit)?;

    let step3 = SasWireMessage {
        obveza: None,
        broj: Some(caller_nonce.to_vec()),
    };
    let step3_bytes =
        serde_json::to_vec(&step3).map_err(|e| PairingError::Serialization(e.to_string()))?;
    write_pairing_msg(stream, &step3_bytes, MAX_SAS_MSG_LEN, line_json).await?;

    Ok(listener_nonce)
}

pub async fn negotiate_sas_listener_async<S>(
    stream: &mut S,
    protocol: &str,
    listener_nonce: &[u8; SAS_NONCE_LEN],
) -> Result<[u8; SAS_NONCE_LEN], PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_sas_listener_mode(stream, protocol, listener_nonce, false).await
}

async fn negotiate_sas_listener_mode<S>(
    stream: &mut S,
    protocol: &str,
    listener_nonce: &[u8; SAS_NONCE_LEN],
    line_json: bool,
) -> Result<[u8; SAS_NONCE_LEN], PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let commit_raw = read_pairing_msg(stream, MAX_SAS_MSG_LEN, line_json).await?;
    let commit_msg: SasWireMessage =
        go_text::from_slice(&commit_raw).map_err(|e| PairingError::Serialization(e.to_string()))?;
    let Some(commit_vec) = commit_msg.obveza else {
        return Err(PairingError::InvalidCommit);
    };
    if commit_vec.len() != 32 {
        return Err(PairingError::InvalidCommit);
    }

    let step2 = SasWireMessage {
        obveza: None,
        broj: Some(listener_nonce.to_vec()),
    };
    let step2_bytes =
        serde_json::to_vec(&step2).map_err(|e| PairingError::Serialization(e.to_string()))?;
    write_pairing_msg(stream, &step2_bytes, MAX_SAS_MSG_LEN, line_json).await?;

    let reveal_raw = read_pairing_msg(stream, MAX_SAS_MSG_LEN, line_json).await?;
    let reveal_msg: SasWireMessage =
        go_text::from_slice(&reveal_raw).map_err(|e| PairingError::Serialization(e.to_string()))?;
    let Some(caller_vec) = reveal_msg.broj else {
        return Err(PairingError::InvalidCommit);
    };
    if caller_vec.len() != SAS_NONCE_LEN || !verify_sas_commit(protocol, &caller_vec, &commit_vec) {
        return Err(PairingError::InvalidCommit);
    }

    caller_vec
        .try_into()
        .map_err(|_| PairingError::InvalidCommit)
}

pub struct PendingPairing<S> {
    stream: S,
    peer_hello: PairHello,
    peer_key: [u8; 32],
    peer_host: Option<String>,
    sas: String,
    is_caller: bool,
    /// The caller, whether this side or the other, announced `META_ADMITS`.
    caller_announced: bool,
    line_json: bool,
}

impl<S> fmt::Debug for PendingPairing<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingPairing")
            .field("peer_hello", &self.peer_hello)
            .field("peer_key", &public_key_to_base64(&self.peer_key))
            .field("peer_host", &self.peer_host)
            .field("sas", &self.sas)
            .field("is_caller", &self.is_caller)
            .finish()
    }
}

impl<S> PendingPairing<S> {
    pub fn sas(&self) -> &str {
        &self.sas
    }

    pub fn peer_key(&self) -> &[u8; 32] {
        &self.peer_key
    }

    pub fn peer_key_base64(&self) -> String {
        public_key_to_base64(&self.peer_key)
    }

    pub fn peer_hello(&self) -> &PairHello {
        &self.peer_hello
    }

    pub fn peer_host(&self) -> Option<&str> {
        self.peer_host.as_deref()
    }

    pub fn is_caller(&self) -> bool {
        self.is_caller
    }
}

impl<S> PendingPairing<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Sends this side's decision, then reads the other's.
    ///
    /// Do not send a new membership this way: it would leave before the other side has
    /// confirmed. A side that admits the other into the network uses
    /// [`Self::finish_after_peer`].
    pub async fn finish<T: Serialize>(
        mut self,
        approved: bool,
        payload: Option<&T>,
    ) -> Result<PairFinishResult, PairingError> {
        let mine = confirm_bytes(approved, payload)?;
        let outcome = within_confirm_timeout(async {
            self.send_confirm(&mine).await?;
            self.read_confirm().await
        })
        .await;
        let _ = self.stream.shutdown().await;
        let theirs = outcome?;
        if !approved || !theirs.approved {
            return Ok(PairFinishResult {
                approved: false,
                payload: None,
            });
        }
        Ok(PairFinishResult {
            approved: true,
            payload: theirs.payload,
        })
    }

    /// Whether this side should finish with [`Self::finish_after_peer`]; `admits` says that
    /// it may admit members and that the person allowed it. The caller waits only if it
    /// announced so ([`META_ADMITS`]), the listener only if the caller did not, so the two
    /// never wait for each other. A side that does not wait uses [`Self::finish`] and hands
    /// over no membership.
    pub fn waits_for_peer(&self, admits: bool) -> bool {
        admits && self.is_caller == self.caller_announced
    }

    /// Confirms the pairing, but only after the other side has: reads its decision first,
    /// hands its payload to `compose`, and sends what `compose` returns. When the other side
    /// refuses or goes away, also after confirming, `compose` is not called. After sending
    /// it waits for the other side to close the connection, which it does as soon as it has
    /// read the answer. A side that closes just while the answer travels looks the same.
    ///
    /// `compose` is the place to issue a membership and to record it. Record it there,
    /// before returning: a computer that holds a membership can then always be revoked. When
    /// `compose` fails, the other side is told that the pairing is refused and the error
    /// comes back as [`PairingError::Application`]. An error after `compose` means that it
    /// is not known whether the payload arrived; what was recorded stays.
    ///
    /// On a side that must not wait ([`Self::waits_for_peer`]) the pairing is refused and
    /// the error is [`PairingError::MustNotWait`]: otherwise both sides could wait.
    pub async fn finish_after_peer<T, F, Fut>(
        mut self,
        compose: F,
    ) -> Result<PairFinishResult, PairingError>
    where
        T: Serialize,
        F: FnOnce(Option<RawJson>) -> Fut,
        Fut: Future<Output = Result<Option<T>, String>>,
    {
        let outcome = self.answer_peer(compose).await;
        let _ = self.stream.shutdown().await;
        outcome
    }

    async fn answer_peer<T, F, Fut>(&mut self, compose: F) -> Result<PairFinishResult, PairingError>
    where
        T: Serialize,
        F: FnOnce(Option<RawJson>) -> Fut,
        Fut: Future<Output = Result<Option<T>, String>>,
    {
        let refusal = confirm_bytes::<()>(false, None)?;
        if !self.waits_for_peer(true) {
            let _ = within_confirm_timeout(self.send_confirm(&refusal)).await;
            return Err(PairingError::MustNotWait);
        }
        let theirs = within_confirm_timeout(self.read_confirm()).await?;
        if !theirs.approved {
            // the other side waits for an answer; the outcome is a refusal either way
            let _ = within_confirm_timeout(self.send_confirm(&refusal)).await;
            return Ok(PairFinishResult {
                approved: false,
                payload: None,
            });
        }
        if let Some(gone) = self.peer_gone().await {
            return Err(PairingError::PeerDisconnectedBeforeConfirm(gone));
        }
        let mine = compose(theirs.payload.clone())
            .await
            .map_err(PairingError::Application)
            .and_then(|payload| confirm_bytes(true, payload.as_ref()));
        match mine {
            Ok(mine) => {
                // it may have left while `compose` ran
                if let Some(gone) = self.peer_gone().await {
                    return Err(PairingError::AnswerNotAcknowledged(gone));
                }
                within_confirm_timeout(self.send_confirm(&mine)).await?
            }
            Err(e) => {
                let _ = within_confirm_timeout(self.send_confirm(&refusal)).await;
                return Err(e);
            }
        }
        match wait_for_close(&mut self.stream, CLOSE_TIMEOUT).await {
            Closing::Closed => Ok(PairFinishResult {
                approved: true,
                payload: theirs.payload,
            }),
            Closing::StillOpen => Err(PairingError::AnswerNotAcknowledged(
                "the peer did not close the connection".to_owned(),
            )),
            Closing::Failed(m) => Err(PairingError::AnswerNotAcknowledged(m)),
        }
    }

    /// Why the other side is no longer there after its confirmation; `None` while it is.
    async fn peer_gone(&mut self) -> Option<String> {
        match wait_for_close(&mut self.stream, PEER_CHECK).await {
            Closing::StillOpen => None,
            Closing::Closed => Some("the peer went away after confirming".to_owned()),
            Closing::Failed(m) => Some(m),
        }
    }

    async fn send_confirm(&mut self, bytes: &[u8]) -> Result<(), PairingError> {
        write_pairing_msg(&mut self.stream, bytes, MAX_CONFIRM_LEN, self.line_json).await
    }

    async fn read_confirm(&mut self) -> Result<PairConfirm, PairingError> {
        let raw = read_pairing_msg(&mut self.stream, MAX_CONFIRM_LEN, self.line_json)
            .await
            .map_err(|e| PairingError::PeerDisconnectedBeforeConfirm(e.to_string()))?;
        go_text::from_slice(&raw)
            .map_err(|e| PairingError::PeerDisconnectedBeforeConfirm(e.to_string()))
    }
}

/// What [`wait_for_close`] saw.
enum Closing {
    /// The other side closed the connection properly.
    Closed,
    /// The time ran out and the connection is still open.
    StillOpen,
    /// The connection broke, or the other side sent something after its confirmation.
    Failed(String),
}

/// Reads until the other side closes the connection, for at most `limit`. White space (the
/// end of the line after a confirmation) is skipped.
async fn wait_for_close<S: AsyncRead + Unpin>(stream: &mut S, limit: Duration) -> Closing {
    let close = async {
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => return Closing::Closed,
                Ok(n) if buf[..n].iter().all(u8::is_ascii_whitespace) => {}
                Ok(_) => return Closing::Failed("unexpected data after the confirmation".into()),
                Err(e) => return Closing::Failed(e.to_string()),
            }
        }
    };
    timeout(limit, close).await.unwrap_or(Closing::StillOpen)
}

/// The bytes of a `Confirm`; the payload goes only with an approval.
fn confirm_bytes<T: Serialize>(
    approved: bool,
    payload: Option<&T>,
) -> Result<Vec<u8>, PairingError> {
    let payload = payload
        .filter(|_| approved)
        .map(RawJson::from_value)
        .transpose()
        .map_err(|e| PairingError::Serialization(e.to_string()))?;
    to_go_json_vec(&PairConfirm { approved, payload })
        .map_err(|e| PairingError::Serialization(e.to_string()))
}

async fn within_confirm_timeout<T>(
    step: impl Future<Output = Result<T, PairingError>>,
) -> Result<T, PairingError> {
    timeout(CONFIRM_TIMEOUT, step).await.unwrap_or_else(|_| {
        Err(PairingError::PeerDisconnectedBeforeConfirm(
            "istekao rok potvrde".to_owned(),
        ))
    })
}

async fn complete_pairing_handshake<S>(
    mut tls_stream: S,
    our_pub: [u8; 32],
    peer_pub: [u8; 32],
    peer_host: Option<String>,
    identity: &PairIdentity,
    is_caller: bool,
    line_json: bool,
) -> Result<PendingPairing<S>, PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if our_pub == peer_pub {
        let _ = tls_stream.shutdown().await;
        return Err(PairingError::SelfPairing);
    }
    let mut our_nonce = [0u8; SAS_NONCE_LEN];
    OsRng.fill_bytes(&mut our_nonce);

    let res = timeout(HANDSHAKE_TIMEOUT, async {
        let peer_hello = exchange_hello_mode(&mut tls_stream, identity, line_json).await?;
        let (caller_nonce, listener_nonce) = if is_caller {
            let ln = negotiate_sas_caller_mode(
                &mut tls_stream,
                &identity.protocol,
                &our_nonce,
                line_json,
            )
            .await?;
            (our_nonce, ln)
        } else {
            let cn = negotiate_sas_listener_mode(
                &mut tls_stream,
                &identity.protocol,
                &our_nonce,
                line_json,
            )
            .await?;
            (cn, our_nonce)
        };
        let sas = compute_sas_code(
            &identity.protocol,
            &our_pub,
            &peer_pub,
            &caller_nonce,
            &listener_nonce,
        );
        Ok::<(PairHello, String), PairingError>((peer_hello, sas))
    })
    .await;

    match res {
        Ok(Ok((peer_hello, sas))) => Ok(PendingPairing {
            caller_announced: if is_caller {
                &identity.meta
            } else {
                &peer_hello.meta
            }
            .get(META_ADMITS)
            .is_some_and(|v| !v.is_empty()),
            stream: tls_stream,
            peer_hello,
            peer_key: peer_pub,
            peer_host,
            sas,
            is_caller,
            line_json,
        }),
        Ok(Err(e)) => {
            let _ = tls_stream.shutdown().await;
            Err(e)
        }
        Err(_) => {
            let _ = tls_stream.shutdown().await;
            Err(PairingError::Io("pairing handshake timed out".to_owned()))
        }
    }
}

/// For the fuzz targets only (`fuzz/`): the steps after TLS (hello, SAS, …) on any stream,
/// as [`dial_pairing_on`] (`is_caller`) and [`accept_pairing_on`] run them.
#[cfg(feature = "fuzzing")]
pub async fn fuzz_pairing_after_tls<S>(
    stream: S,
    our_pub: [u8; 32],
    peer_pub: [u8; 32],
    identity: &PairIdentity,
    is_caller: bool,
    line_json: bool,
) -> Result<PendingPairing<S>, PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    complete_pairing_handshake(
        stream, our_pub, peer_pub, None, identity, is_caller, line_json,
    )
    .await
}

pub async fn dial_pairing_on<S>(
    stream: S,
    peer_host: Option<String>,
    sk: &SigningKey,
    identity: &PairIdentity,
) -> Result<PendingPairing<ClientTlsStream<S>>, PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (tls_stream, verified) = timeout(
        HANDSHAKE_TIMEOUT,
        handshake_pairing_client(stream, sk, &identity.protocol),
    )
    .await
    .map_err(|_| PairingError::NotAPeer("TLS handshake timed out".to_owned()))??;

    let line_json = tls_stream.get_ref().1.alpn_protocol().is_none();
    complete_pairing_handshake(
        tls_stream,
        sk.verifying_key().to_bytes(),
        verified.public_key,
        peer_host,
        identity,
        true,
        line_json,
    )
    .await
}

pub async fn accept_pairing_on<S>(
    stream: S,
    peer_host: Option<String>,
    sk: &SigningKey,
    identity: &PairIdentity,
) -> Result<PendingPairing<ServerTlsStream<S>>, PairingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (tls_stream, verified) = timeout(
        HANDSHAKE_TIMEOUT,
        handshake_pairing_server(stream, sk, &identity.protocol),
    )
    .await
    .map_err(|_| PairingError::NotAPeer("TLS handshake timed out".to_owned()))??;

    let line_json = tls_stream.get_ref().1.alpn_protocol().is_none();
    complete_pairing_handshake(
        tls_stream,
        sk.verifying_key().to_bytes(),
        verified.public_key,
        peer_host,
        identity,
        false,
        line_json,
    )
    .await
}

pub async fn dial_pairing(
    addr: SocketAddr,
    sk: &SigningKey,
    identity: &PairIdentity,
) -> Result<PendingPairing<ClientTlsStream<TcpStream>>, PairingError> {
    let tcp = timeout(Duration::from_secs(15), TcpStream::connect(addr))
        .await
        .map_err(|_| PairingError::Io("istekao rok TCP spajanja".to_owned()))?
        .map_err(|e| PairingError::Io(e.to_string()))?;
    let peer_host = Some(addr.ip().to_string());
    dial_pairing_on(tcp, peer_host, sk, identity).await
}

/// Waits for one valid pairing handshake on `listener`. Connections that fail the
/// TLS 1.3 handshake (`PairingError::NotAPeer`, such as port probes) are ignored so
/// that the listener stays open for the real peer.
pub async fn listen_pairing(
    listener: &TcpListener,
    sk: &SigningKey,
    identity: &PairIdentity,
) -> Result<PendingPairing<ServerTlsStream<TcpStream>>, PairingError> {
    loop {
        let (tcp, remote) = listener
            .accept()
            .await
            .map_err(|e| PairingError::Io(e.to_string()))?;
        let peer_host = Some(remote.ip().to_string());
        match accept_pairing_on(tcp, peer_host, sk, identity).await {
            Ok(pending) => return Ok(pending),
            Err(PairingError::NotAPeer(_)) => continue,
            Err(other) => return Err(other),
        }
    }
}

#[derive(Debug)]
pub enum ActivePendingPairing {
    Dialed(PendingPairing<ClientTlsStream<TcpStream>>),
    Accepted(PendingPairing<ServerTlsStream<TcpStream>>),
}

impl ActivePendingPairing {
    pub fn sas(&self) -> &str {
        match self {
            Self::Dialed(p) => p.sas(),
            Self::Accepted(p) => p.sas(),
        }
    }

    pub fn peer_key(&self) -> &[u8; 32] {
        match self {
            Self::Dialed(p) => p.peer_key(),
            Self::Accepted(p) => p.peer_key(),
        }
    }

    pub fn peer_key_base64(&self) -> String {
        match self {
            Self::Dialed(p) => p.peer_key_base64(),
            Self::Accepted(p) => p.peer_key_base64(),
        }
    }

    pub fn peer_hello(&self) -> &PairHello {
        match self {
            Self::Dialed(p) => p.peer_hello(),
            Self::Accepted(p) => p.peer_hello(),
        }
    }

    pub fn peer_host(&self) -> Option<&str> {
        match self {
            Self::Dialed(p) => p.peer_host(),
            Self::Accepted(p) => p.peer_host(),
        }
    }

    pub async fn finish<T: Serialize>(
        self,
        approved: bool,
        payload: Option<&T>,
    ) -> Result<PairFinishResult, PairingError> {
        match self {
            Self::Dialed(p) => p.finish(approved, payload).await,
            Self::Accepted(p) => p.finish(approved, payload).await,
        }
    }

    /// See [`PendingPairing::waits_for_peer`].
    pub fn waits_for_peer(&self, admits: bool) -> bool {
        match self {
            Self::Dialed(p) => p.waits_for_peer(admits),
            Self::Accepted(p) => p.waits_for_peer(admits),
        }
    }

    /// See [`PendingPairing::finish_after_peer`].
    pub async fn finish_after_peer<T, F, Fut>(
        self,
        compose: F,
    ) -> Result<PairFinishResult, PairingError>
    where
        T: Serialize,
        F: FnOnce(Option<RawJson>) -> Fut,
        Fut: Future<Output = Result<Option<T>, String>>,
    {
        match self {
            Self::Dialed(p) => p.finish_after_peer(compose).await,
            Self::Accepted(p) => p.finish_after_peer(compose).await,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PairSlotSnapshot {
    pub waiting: bool,
    pub pending: bool,
    pub listen_port: Option<u16>,
    pub sas: Option<String>,
    pub peer_device_id: Option<String>,
    pub peer_name: Option<String>,
    pub peer_public_key: Option<String>,
    pub peer_host: Option<String>,
    pub error: Option<String>,
}

struct PairingSlotInner {
    /// Number of the last wait or call. Only that one may put a pairing up for decision.
    generation: u64,
    /// Generation and address of the call under way; stale once `generation` moves on.
    dialing: Option<(u64, SocketAddr)>,
    waiting_cancel: Option<oneshot::Sender<()>>,
    listen_port: Option<u16>,
    /// The pairing that waits for a decision, and the runtime its connection runs on.
    pending: Option<(ActivePendingPairing, Handle)>,
    last_error: Option<String>,
}

impl PairingSlotInner {
    /// Stops waiting, if any, and takes a new number: nothing started before this
    /// can put a pairing up for decision.
    fn supersede(&mut self) -> u64 {
        if let Some(cancel) = self.waiting_cancel.take() {
            let _ = cancel.send(());
        }
        self.listen_port = None;
        self.generation += 1;
        self.generation
    }

    /// Puts a pairing up for decision. It comes back when the wait or call `generation` is
    /// no longer the last one or another pairing already waits: a waiting pairing is never
    /// replaced. The caller refuses the returned pairing after it lets go of the lock.
    #[must_use]
    fn put_up_for_decision(
        &mut self,
        generation: u64,
        pairing: ActivePendingPairing,
        runtime: &Handle,
    ) -> Option<ActivePendingPairing> {
        if self.generation != generation || self.pending.is_some() {
            return Some(pairing);
        }
        self.pending = Some((pairing, runtime.clone()));
        None
    }
}

/// Clears `dialing` when the call ends, also when its future is dropped midway.
struct DialingGuard {
    inner: Arc<Mutex<PairingSlotInner>>,
    generation: u64,
}

impl Drop for DialingGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock()
            && matches!(guard.dialing, Some((generation, _)) if generation == self.generation)
        {
            guard.dialing = None;
        }
    }
}

#[derive(Clone)]
pub struct PairingSessionSlot {
    inner: Arc<Mutex<PairingSlotInner>>,
}

impl fmt::Debug for PairingSessionSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingSessionSlot").finish_non_exhaustive()
    }
}

impl Default for PairingSessionSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingSessionSlot {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(PairingSlotInner {
                generation: 0,
                dialing: None,
                waiting_cancel: None,
                listen_port: None,
                pending: None,
                last_error: None,
            })),
        }
    }

    pub fn snapshot(&self) -> PairSlotSnapshot {
        let guard = self.inner.lock().expect("pairing slot lock");
        let mut snap = PairSlotSnapshot {
            waiting: guard.waiting_cancel.is_some(),
            pending: guard.pending.is_some(),
            listen_port: guard.listen_port,
            error: guard.last_error.clone(),
            ..Default::default()
        };
        if let Some((ref p, _)) = guard.pending {
            snap.sas = Some(p.sas().to_owned());
            snap.peer_device_id = Some(p.peer_hello().device_id.clone());
            snap.peer_name = Some(p.peer_hello().name.clone());
            snap.peer_public_key = Some(p.peer_key_base64());
            snap.peer_host = p.peer_host().map(ToOwned::to_owned);
        }
        snap
    }

    pub async fn start_listening(
        &self,
        bind_addr: SocketAddr,
        sk: SigningKey,
        identity: PairIdentity,
    ) -> Result<PairSlotSnapshot, String> {
        {
            let guard = self.inner.lock().expect("pairing slot lock");
            if guard.waiting_cancel.is_some() || guard.pending.is_some() {
                return Err(PairingError::AlreadyPairing.to_string());
            }
        }
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("Greska otvaranja porta za uparivanje: {e}"))?;
        let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (tx, rx) = oneshot::channel();
        let my_gen = {
            let mut guard = self.inner.lock().expect("pairing slot lock");
            // checked again: the lock was free while the port was being opened
            if guard.waiting_cancel.is_some() || guard.pending.is_some() {
                return Err(PairingError::AlreadyPairing.to_string());
            }
            let generation = guard.supersede();
            guard.waiting_cancel = Some(tx);
            guard.listen_port = Some(local_port);
            guard.last_error = None;
            generation
        };

        let inner = self.inner.clone();
        tokio::spawn(async move {
            let res = tokio::select! {
                _ = rx => return,
                r = listen_pairing(&listener, &sk, &identity) => r,
            };
            let runtime = Handle::current();
            let refused = {
                let mut guard = inner.lock().expect("pairing slot lock");
                if guard.generation == my_gen {
                    guard.waiting_cancel = None;
                    guard.listen_port = None;
                }
                match res {
                    Ok(pending) => {
                        let pending = ActivePendingPairing::Accepted(pending);
                        guard.put_up_for_decision(my_gen, pending, &runtime)
                    }
                    Err(e) => {
                        if guard.generation == my_gen {
                            guard.last_error = Some(e.to_string());
                        }
                        None
                    }
                }
            };
            if let Some(refused) = refused {
                reject_on(&runtime, refused);
            }
        });

        Ok(self.snapshot())
    }

    /// Stops waiting and refuses the pairing that waits for a decision, if any. A call that
    /// arrived just as the wait was stopped is refused too. A call this side has under way
    /// goes on. It may be called from any thread, also outside the Tokio runtime.
    pub fn stop_listening(&self) -> PairSlotSnapshot {
        let refused = {
            let mut guard = self.inner.lock().expect("pairing slot lock");
            if guard.waiting_cancel.is_some() {
                guard.supersede();
            }
            guard.pending.take()
        };
        if let Some((pending, runtime)) = refused {
            reject_on(&runtime, pending);
        }
        self.snapshot()
    }

    /// Calls a device that waits to pair. This side stops waiting at once, also when the
    /// call fails. A second call to the same address does not interrupt the first one, it
    /// fails with the text of `PairingError::AlreadyPairing`. A call to another address or
    /// `start_listening` replaces it, and the replaced call fails with the text of
    /// `PairingError::Superseded`.
    pub async fn dial(
        &self,
        addr: SocketAddr,
        sk: SigningKey,
        identity: PairIdentity,
    ) -> Result<PairSlotSnapshot, String> {
        let my_gen = {
            let mut guard = self.inner.lock().expect("pairing slot lock");
            if guard.pending.is_some() || guard.dialing == Some((guard.generation, addr)) {
                return Err(PairingError::AlreadyPairing.to_string());
            }
            let generation = guard.supersede();
            guard.dialing = Some((generation, addr));
            generation
        };
        let _dialing = DialingGuard {
            inner: self.inner.clone(),
            generation: my_gen,
        };
        let pending = dial_pairing(addr, &sk, &identity)
            .await
            .map_err(|e| e.to_string())?;
        let runtime = Handle::current();
        let refused = {
            let mut guard = self.inner.lock().expect("pairing slot lock");
            let pending = ActivePendingPairing::Dialed(pending);
            let refused = guard.put_up_for_decision(my_gen, pending, &runtime);
            if refused.is_none() {
                guard.last_error = None;
            }
            refused
        };
        if let Some(refused) = refused {
            reject_on(&runtime, refused);
            return Err(PairingError::Superseded.to_string());
        }
        Ok(self.snapshot())
    }

    /// Takes the pairing that waits for a decision, to approve it. `seen_sas` is the code the
    /// person compared, taken from the screen on which they approved, not read again from
    /// `snapshot`. With another code the pairing keeps waiting. To refuse a pairing, call
    /// `stop_listening`; that needs no code.
    pub fn take_pending(&self, seen_sas: &str) -> Result<ActivePendingPairing, PairingError> {
        let mut guard = self.inner.lock().expect("pairing slot lock");
        match &guard.pending {
            None => return Err(PairingError::NoPendingPairing),
            Some((pending, _)) if pending.sas() != seen_sas => return Err(PairingError::OtherCode),
            Some(_) => {}
        }
        let (pending, _) = guard.pending.take().ok_or(PairingError::NoPendingPairing)?;
        Ok(pending)
    }
}

/// Refuses a pairing without waiting for the other side. Call it from within the Tokio runtime.
pub fn reject_pending_in_background(pending: ActivePendingPairing) {
    reject_on(&Handle::current(), pending);
}

fn reject_on(runtime: &Handle, pending: ActivePendingPairing) {
    runtime.spawn(async move {
        let _ = pending.finish::<serde_json::Value>(false, None).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_signing_key;
    use serde_json::json;

    /// (message, JSON text, what Go does). Go column: go1.27.1, `json.Unmarshal` into the
    /// Go side's hello and confirmation. Go reads them only from an object; `null` and `{}`
    /// leave them empty, and Rust reads them so too (more rows: the edge table of
    /// `wire::conversation_v1`).
    #[test]
    fn pairing_messages_read_only_from_objects_as_in_go() {
        for (kind, text, go) in [
            ("hello", "[]", "GRESKA"),
            ("hello", "null", "OK"),
            ("hello", "{}", "OK"),
            ("confirm", "null", "OK"),
            ("confirm", "{}", "OK"),
            ("hello", r#"["p","d","n","v"]"#, "GRESKA"),
            (
                "hello",
                r#"{"protocol":"p","deviceId":"d","name":"n","version":"v"}"#,
                "OK",
            ),
            ("confirm", "[]", "GRESKA"),
            ("confirm", "[true]", "GRESKA"),
            ("confirm", r#"{"approved":true}"#, "OK"),
        ] {
            let got = if kind == "hello" {
                serde_json::from_str::<PairHello>(text).is_ok()
            } else {
                serde_json::from_str::<PairConfirm>(text).is_ok()
            };
            assert_eq!(got, go == "OK", "{kind} {text}");
        }
    }

    #[test]
    fn sas_code_is_order_independent_for_keys_and_order_dependent_for_nonces() {
        let a = [0x10u8; 32];
        let b = [0x20u8; 32];
        let nc = [0x01u8; 32];
        let nl = [0x02u8; 32];

        let s1 = compute_sas_code("list2cart", &a, &b, &nc, &nl);
        let s2 = compute_sas_code("list2cart", &b, &a, &nc, &nl);
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 6);

        let s_swapped_nonces = compute_sas_code("list2cart", &a, &b, &nl, &nc);
        assert_ne!(s1, s_swapped_nonces);

        let s_other_proto = compute_sas_code("list2cart-sim", &a, &b, &nc, &nl);
        assert_ne!(s1, s_other_proto);
    }

    #[test]
    fn sas_commit_reveal_verifies_and_rejects_tampered_nonce() {
        let nonce = [0xABu8; SAS_NONCE_LEN];
        let commit = compute_sas_commit("list2cart", &nonce);
        assert!(verify_sas_commit("list2cart", &nonce, &commit));

        let mut bad = nonce;
        bad[0] ^= 1;
        assert!(!verify_sas_commit("list2cart", &bad, &commit));
        assert!(!verify_sas_commit("list2cart", &[0u8; 16], &commit));
    }

    #[tokio::test]
    async fn full_tls13_pairing_agrees_on_sas_and_exchanges_payload_only_on_mutual_approval() {
        let sk_a = generate_signing_key();
        let sk_b = generate_signing_key();
        let id_a = PairIdentity {
            protocol: "list2cart".to_owned(),
            device_id: "A".to_owned(),
            name: "Mobitel A".to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        };
        let id_b = PairIdentity {
            protocol: "list2cart".to_owned(),
            device_id: "B".to_owned(),
            name: "Laptop B".to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();

        // Send a raw non-TLS probe first: `listen_pairing` must skip `NotAPeer` and keep waiting!
        let probe_addr = addr;
        tokio::spawn(async move {
            if let Ok(mut raw) = TcpStream::connect(probe_addr).await {
                let _ = raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
                let _ = raw.shutdown().await;
            }
        });

        let sk_a_clone = sk_a.clone();
        let id_a_clone = id_a.clone();
        let listen_task =
            tokio::spawn(async move { listen_pairing(&listener, &sk_a_clone, &id_a_clone).await });

        tokio::time::sleep(Duration::from_millis(25)).await;
        let dial_pending = dial_pairing(addr, &sk_b, &id_b).await.expect("dial");
        let listen_pending = listen_task.await.unwrap().expect("listen");

        assert_eq!(dial_pending.sas(), listen_pending.sas());
        assert_eq!(dial_pending.sas().len(), 6);
        assert_eq!(
            dial_pending.peer_key(),
            &sk_a.verifying_key().to_bytes(),
            "dialer learns listener's TLS-proven public key"
        );
        assert_eq!(
            listen_pending.peer_key(),
            &sk_b.verifying_key().to_bytes(),
            "listener learns dialer's TLS-proven public key"
        );
        assert_eq!(dial_pending.peer_hello().device_id, "A");
        assert_eq!(listen_pending.peer_hello().device_id, "B");

        let finish_a = tokio::spawn(async move {
            listen_pending
                .finish(true, Some(&json!({"note": "from A"})))
                .await
        });
        let res_b = dial_pending
            .finish(true, Some(&json!({"note": "from B"})))
            .await
            .expect("finish B");
        let res_a = finish_a.await.unwrap().expect("finish A");

        assert!(res_a.approved && res_b.approved);
        assert_eq!(
            res_b
                .payload
                .map(|p| serde_json::from_slice::<serde_json::Value>(p.as_bytes()).unwrap()),
            Some(serde_json::json!({"note": "from A"}))
        );
        assert_eq!(
            res_a
                .payload
                .map(|p| serde_json::from_slice::<serde_json::Value>(p.as_bytes()).unwrap()),
            Some(serde_json::json!({"note": "from B"}))
        );
    }

    /// Two computers that agreed on a code; the caller first. `meta` is theirs, in order.
    async fn agreed(meta: [BTreeMap<String, String>; 2]) -> [ActivePendingPairing; 2] {
        let identity = |id: &str, meta: &BTreeMap<String, String>| PairIdentity {
            protocol: "proba".to_owned(),
            device_id: id.to_owned(),
            name: id.to_owned(),
            version: "0.1.0".to_owned(),
            meta: meta.clone(),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let (sk_a, id_a) = (generate_signing_key(), identity("ured-a", &meta[1]));
        let accepted = tokio::spawn(async move {
            let (io, _) = ln.accept().await.unwrap();
            accept_pairing_on(io, None, &sk_a, &id_a).await.unwrap()
        });
        let io = TcpStream::connect(addr).await.unwrap();
        let dialed = dial_pairing_on(
            io,
            None,
            &generate_signing_key(),
            &identity("laptop-b", &meta[0]),
        )
        .await
        .unwrap();
        [
            ActivePendingPairing::Dialed(dialed),
            ActivePendingPairing::Accepted(accepted.await.unwrap()),
        ]
    }

    #[tokio::test]
    async fn payload_is_composed_only_after_the_peer_confirmed() {
        let [caller, listener] = agreed(Default::default()).await;
        let composed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = composed.clone();
        let admits = tokio::spawn(listener.finish_after_peer(move |theirs| async move {
            seen.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(theirs.unwrap().as_bytes(), br#"{"note":"b"}"#);
            Ok(Some(json!({"for_you": 1})))
        }));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!composed.load(std::sync::atomic::Ordering::SeqCst));
        // a computer with an older release: sends first, then reads
        let b = caller
            .finish(true, Some(&json!({"note": "b"})))
            .await
            .unwrap();
        let a = admits.await.unwrap().unwrap();
        assert!(a.approved && b.approved);
        assert_eq!(b.payload.unwrap().as_bytes(), br#"{"for_you":1}"#);
        assert_eq!(a.payload.unwrap().as_bytes(), br#"{"note":"b"}"#);
    }

    #[tokio::test]
    async fn nothing_is_composed_for_a_peer_that_refused_or_left() {
        async fn never(_: Option<RawJson>) -> Result<Option<u8>, String> {
            panic!("composed without the peer's confirmation")
        }
        let [caller, listener] = agreed(Default::default()).await;
        let a = tokio::spawn(listener.finish_after_peer(never));
        let b = caller.finish(false, None::<&u8>).await.unwrap();
        let a = a.await.unwrap().unwrap();
        assert!(!a.approved && !b.approved);

        let [caller, listener] = agreed(Default::default()).await;
        drop(caller);
        assert!(matches!(
            listener.finish_after_peer(never).await,
            Err(PairingError::PeerDisconnectedBeforeConfirm(_))
        ));
    }

    #[tokio::test]
    async fn peer_is_refused_when_the_payload_cannot_be_composed() {
        let [caller, listener] = agreed(Default::default()).await;
        let a = tokio::spawn(listener.finish_after_peer(|_| async {
            Err::<Option<u8>, _>("the ledger is full".to_owned())
        }));
        let b = caller.finish(true, Some(&1)).await.unwrap();
        assert!(!b.approved && b.payload.is_none());
        assert_eq!(
            a.await.unwrap(),
            Err(PairingError::Application("the ledger is full".to_owned()))
        );
    }

    #[tokio::test]
    async fn a_side_that_must_not_wait_refuses_instead() {
        let announces = BTreeMap::from([(META_ADMITS.to_owned(), "1".to_owned())]);
        for (caller_meta, listener_waits) in [(announces, true), (BTreeMap::new(), false)] {
            let [caller, listener] = agreed([caller_meta, BTreeMap::new()]).await;
            let (wrong, other) = if listener_waits {
                (listener, caller)
            } else {
                (caller, listener)
            };
            let other = tokio::spawn(other.finish(true, None::<&u8>));
            let outcome = wrong
                .finish_after_peer(|_| async { panic!("composed") as Result<Option<u8>, String> })
                .await;
            assert_eq!(outcome, Err(PairingError::MustNotWait));
            // the refusal goes out at once, so the connection may already be closed
            // when the other side confirms: a refusal or an error, never approved
            let other = other.await.unwrap();
            assert!(!other.as_ref().is_ok_and(|r| r.approved), "{other:?}");
        }
    }

    /// The other side only reads here, so the connection stays open until the refusal is in.
    #[tokio::test]
    async fn a_side_that_must_not_wait_sends_the_refusal() {
        let announces = BTreeMap::from([(META_ADMITS.to_owned(), "1".to_owned())]);
        for (caller_meta, listener_waits) in [(announces, true), (BTreeMap::new(), false)] {
            let [caller, listener] = agreed([caller_meta, BTreeMap::new()]).await;
            let (wrong, other) = if listener_waits {
                (listener, caller)
            } else {
                (caller, listener)
            };
            let other = tokio::spawn(async move {
                match other {
                    ActivePendingPairing::Dialed(mut p) => p.read_confirm().await,
                    ActivePendingPairing::Accepted(mut p) => p.read_confirm().await,
                }
            });
            let outcome = wrong
                .finish_after_peer(|_| async { panic!("composed") as Result<Option<u8>, String> })
                .await;
            assert_eq!(outcome, Err(PairingError::MustNotWait));
            let refusal = other.await.unwrap().expect("a refusal");
            assert!(!refusal.approved && refusal.payload.is_none());
        }
    }

    /// Confirms on the side of the caller without waiting for the answer.
    async fn confirm_only(caller: ActivePendingPairing) -> ClientTlsStream<TcpStream> {
        let ActivePendingPairing::Dialed(mut p) = caller else {
            panic!("the caller comes first")
        };
        let yes = confirm_bytes::<u8>(true, None).unwrap();
        p.send_confirm(&yes).await.unwrap();
        p.stream
    }

    #[tokio::test]
    async fn nothing_is_composed_for_a_peer_that_confirmed_and_left() {
        let [caller, listener] = agreed(Default::default()).await;
        let mut stream = confirm_only(caller).await;
        stream.shutdown().await.unwrap();
        let outcome = listener
            .finish_after_peer(|_| async { panic!("composed") as Result<Option<u8>, String> })
            .await;
        assert!(
            matches!(outcome, Err(PairingError::PeerDisconnectedBeforeConfirm(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_peer_that_leaves_before_the_answer_is_not_a_completed_pairing() {
        let [caller, listener] = agreed(Default::default()).await;
        let mut stream = confirm_only(caller).await;
        let outcome = listener
            .finish_after_peer(|_| async move {
                stream.shutdown().await.unwrap();
                Ok(Some(1u8))
            })
            .await;
        assert!(
            matches!(outcome, Err(PairingError::AnswerNotAcknowledged(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_peer_that_never_closes_did_not_acknowledge_the_answer() {
        let [caller, listener] = agreed(Default::default()).await;
        let _stream = confirm_only(caller).await;
        let outcome = listener
            .finish_after_peer(|_| async { Ok(Some(1u8)) })
            .await;
        assert!(
            matches!(outcome, Err(PairingError::AnswerNotAcknowledged(_))),
            "{outcome:?}"
        );
    }

    /// The caller confirms, sends `extra`, reads the answer and then leaves through `leave`.
    async fn outcome_when_caller<F>(
        extra: &'static [u8],
        leave: impl FnOnce(ClientTlsStream<TcpStream>) -> F + Send + 'static,
    ) -> Result<PairFinishResult, PairingError>
    where
        F: Future<Output = ()> + Send,
    {
        let [caller, listener] = agreed(Default::default()).await;
        let mut stream = confirm_only(caller).await;
        stream.write_all(extra).await.unwrap();
        stream.flush().await.unwrap();
        let caller = tokio::spawn(async move {
            let mut answer = [0u8; 1];
            stream.read_exact(&mut answer).await.unwrap();
            leave(stream).await;
        });
        let outcome = listener
            .finish_after_peer(|_| async { Ok(Some(1u8)) })
            .await;
        caller.await.unwrap();
        outcome
    }

    async fn close(mut stream: ClientTlsStream<TcpStream>) {
        stream.shutdown().await.unwrap();
        let _ = stream.read_to_end(&mut Vec::new()).await;
    }

    #[tokio::test]
    async fn a_connection_that_breaks_after_the_answer_is_not_an_acknowledgement() {
        // dropped without the closing message of TLS
        let outcome = outcome_when_caller(b"", |stream| async { drop(stream) }).await;
        assert!(
            matches!(outcome, Err(PairingError::AnswerNotAcknowledged(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn whitespace_after_the_confirmation_is_skipped() {
        for extra in [&b""[..], b" \r\n"] {
            let outcome = outcome_when_caller(extra, close).await;
            assert!(outcome.as_ref().is_ok_and(|r| r.approved), "{outcome:?}");
        }
    }

    #[tokio::test]
    async fn only_one_of_two_admitting_computers_waits() {
        let announces = || BTreeMap::from([(META_ADMITS.to_owned(), "1".to_owned())]);
        // the caller's announcement decides; a listener's is not looked at
        for listeners in [BTreeMap::new(), announces()] {
            let [caller, listener] = agreed([announces(), listeners.clone()]).await;
            assert!(caller.waits_for_peer(true) && !listener.waits_for_peer(true));
            assert!(!caller.waits_for_peer(false));
            let [caller, listener] = agreed([BTreeMap::new(), listeners]).await;
            assert!(!caller.waits_for_peer(true) && listener.waits_for_peer(true));
            assert!(!listener.waits_for_peer(false));
        }
    }

    #[tokio::test]
    async fn refusal_on_either_side_hands_over_nothing() {
        let sk_a = generate_signing_key();
        let sk_b = generate_signing_key();
        let id_a = PairIdentity {
            protocol: "list2cart".to_owned(),
            device_id: "A".to_owned(),
            name: "A".to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        };
        let id_b = PairIdentity {
            protocol: "list2cart".to_owned(),
            device_id: "B".to_owned(),
            name: "B".to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        };

        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let sk_a_clone = sk_a.clone();
        let id_a_clone = id_a.clone();
        let srv = tokio::spawn(async move {
            let p = accept_pairing_on(s_io, None, &sk_a_clone, &id_a_clone)
                .await
                .unwrap();
            p.finish(false, Some(&json!({"secret": "never"}))).await
        });

        let cli_p = dial_pairing_on(c_io, None, &sk_b, &id_b).await.unwrap();
        let cli_res = cli_p
            .finish(true, Some(&json!({"secret": "from B"})))
            .await
            .unwrap();
        let srv_res = srv.await.unwrap().unwrap();

        assert!(!cli_res.approved);
        assert_eq!(cli_res.payload, None);
        assert!(!srv_res.approved);
        assert_eq!(srv_res.payload, None);
    }

    #[tokio::test]
    async fn rejects_wrong_protocol_legacy_sas_broken_commit_and_truncated_steps() {
        let sk_a = generate_signing_key();
        let sk_b = generate_signing_key();
        let id_a = PairIdentity {
            protocol: "list2cart".to_owned(),
            device_id: "A".to_owned(),
            name: "A".to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        };

        // 1. Wrong protocol rejected at TLS ALPN / certificate CN verification
        let id_wrong = PairIdentity {
            protocol: "list2cart-sim".to_owned(),
            device_id: "B".to_owned(),
            name: "B".to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        };
        let (c1, s1) = tokio::io::duplex(16 * 1024);
        let sk_a1 = sk_a.clone();
        let id_a1 = id_a.clone();
        let t1 = tokio::spawn(async move { accept_pairing_on(s1, None, &sk_a1, &id_a1).await });
        let r1 = dial_pairing_on(c1, None, &sk_b, &id_wrong).await;
        assert!(matches!(
            r1,
            Err(PairingError::WrongProtocol { .. }
                | PairingError::NotAPeer(_)
                | PairingError::Tls(_))
        ));
        let _ = t1.await;

        // 2. Legacy SAS (< 2) rejected in Hello
        let (mut c2, mut s2) = tokio::io::duplex(16 * 1024);
        let id_a2 = id_a.clone();
        let t2 = tokio::spawn(async move {
            let legacy_hello = PairHello {
                protocol: "list2cart".to_owned(),
                device_id: "old".to_owned(),
                name: "Old".to_owned(),
                version: "0.0.1".to_owned(),
                meta: BTreeMap::new(),
                sas: 0,
            };
            let _ = read_frame_async(&mut s2, MAX_HELLO_LEN).await;
            let bytes = serde_json::to_vec(&legacy_hello).unwrap();
            write_frame_async(&mut s2, &bytes, MAX_HELLO_LEN)
                .await
                .unwrap();
        });
        let r2 = exchange_hello_async(&mut c2, &id_a2).await;
        assert!(matches!(r2, Err(PairingError::LegacySasUnsupported)));
        let _ = t2.await;

        // 3. Broken commit (caller reveals a different nonce than committed) is rejected with InvalidCommit
        let (mut c3, mut s3) = tokio::io::duplex(16 * 1024);
        let t3 = tokio::spawn(async move {
            let committed = [0x11u8; SAS_NONCE_LEN];
            let revealed = [0x22u8; SAS_NONCE_LEN];
            let commit = compute_sas_commit("list2cart", &committed);
            let m1 = serde_json::to_vec(&SasWireMessage {
                obveza: Some(commit.to_vec()),
                broj: None,
            })
            .unwrap();
            write_frame_async(&mut c3, &m1, MAX_SAS_MSG_LEN)
                .await
                .unwrap();
            let _ = read_frame_async(&mut c3, MAX_SAS_MSG_LEN).await.unwrap();
            let m3 = serde_json::to_vec(&SasWireMessage {
                obveza: None,
                broj: Some(revealed.to_vec()),
            })
            .unwrap();
            write_frame_async(&mut c3, &m3, MAX_SAS_MSG_LEN)
                .await
                .unwrap();
        });
        let listener_nonce = [0x33u8; SAS_NONCE_LEN];
        let r3 = negotiate_sas_listener_async(&mut s3, "list2cart", &listener_nonce).await;
        assert!(matches!(r3, Err(PairingError::InvalidCommit)));
        let _ = t3.await;

        // 4. Short commit or short listener nonce is rejected with InvalidCommit
        let (mut c4, mut s4) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let bad = serde_json::to_vec(&SasWireMessage {
                obveza: Some(vec![1, 2, 3]),
                broj: None,
            })
            .unwrap();
            let _ = write_frame_async(&mut c4, &bad, MAX_SAS_MSG_LEN).await;
        });
        assert!(matches!(
            negotiate_sas_listener_async(&mut s4, "list2cart", &listener_nonce).await,
            Err(PairingError::InvalidCommit)
        ));
    }

    /// The number in a code-agreement message, 32 bytes of 0x11, written as it may come
    /// off the wire. What Go's `json.Decoder` makes of each, measured with go1.27.1: the
    /// same 32 bytes, an error, or nothing (`null`). Spaces and tabs at the edge used to be
    /// trimmed here; Go refuses them.
    #[test]
    fn sas_number_reads_as_go_reads_bytes() {
        let b64 = "ERERERERERERERERERERERERERERERERERERERERERE=";
        let nums = vec!["17"; 32].join(",");
        let cases = [
            (format!("\"{b64}\""), "isti"),
            (format!("\"{}F=\"", &b64[..42]), "isti"),
            (format!("\"{}\\n{}\"", &b64[..20], &b64[20..]), "isti"),
            (format!("[{nums}]"), "isti"),
            (format!("\"{b64}\\n\""), "isti"),
            (format!("\" {b64}\""), "greska"),
            (format!("\"{b64} \""), "greska"),
            (format!("\"{b64}\\t\""), "greska"),
            (format!("\"\\t{b64}\""), "greska"),
            ("null".to_owned(), "prazno"),
        ];
        for (value, go) in cases {
            let wire = format!(r#"{{"broj":{value}}}"#);
            let got = match serde_json::from_str::<SasWireMessage>(&wire) {
                Err(_) => "greska",
                Ok(m) if m.broj.as_deref() == Some([0x11u8; 32].as_slice()) => "isti",
                Ok(m) if m.broj.is_none() => "prazno",
                Ok(_) => "drugo",
            };
            assert_eq!(got, go, "{wire}");
        }
    }

    /// Code agreement with the other side's messages written by hand. The Go column is
    /// the Go side's caller and listener steps over a `json.Decoder`, measured with
    /// go1.27.1: each step looks only at the length of the field it needs, so the other
    /// field may come along, empty or not. `{N}` is 32 bytes of 0x11, `{O}` the commitment
    /// to it, `{W}` 32 bytes of 0x33.
    #[tokio::test]
    async fn sas_steps_decide_as_go() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let protocol = "gocop";
        let n = [0x11u8; SAS_NONCE_LEN];
        let nb = STANDARD.encode(n);
        let ob = STANDARD.encode(compute_sas_commit(protocol, &n));
        assert_eq!(ob, "1P8DnN/lQvCaXqYRRfiIgK7UM0K0P7K8w7STPpG5dEo=");
        let wb = STANDARD.encode([0x33u8; SAS_NONCE_LEN]);
        let fill = |s: &str| {
            s.replace("{N}", &nb)
                .replace("{O}", &ob)
                .replace("{W}", &wb)
        };
        let mine = [0x22u8; SAS_NONCE_LEN];

        // The listener's answer to the caller.
        let caller = [
            (r#"{"broj":"{N}"}"#, true),
            (r#"{"obveza":"","broj":"{N}"}"#, true),
            (r#"{"obveza":[],"broj":"{N}"}"#, true),
            (r#"{"obveza":"AA==","broj":"{N}"}"#, true),
            (r#"{"obveza":null,"broj":"{N}"}"#, true),
            (r#"{"obveza":"{O}","broj":"{N}"}"#, true),
            (r#"{"Broj":"{N}"}"#, true),
            (r#"{"broj":"AA=="}"#, false),
            (r#"{"broj":""}"#, false),
            ("{}", false),
            (r#"{"broj":"{N}","broj":null}"#, false),
        ];
        for (reply, go_ok) in caller {
            let reply = fill(reply);
            let (mut a, mut b) = tokio::io::duplex(16 * 1024);
            let peer = {
                let reply = reply.clone();
                tokio::spawn(async move {
                    let _ = read_frame_async(&mut b, MAX_SAS_MSG_LEN).await;
                    let _ = write_frame_async(&mut b, reply.as_bytes(), MAX_SAS_MSG_LEN).await;
                    let _ = read_frame_async(&mut b, MAX_SAS_MSG_LEN).await;
                })
            };
            let got = negotiate_sas_caller_async(&mut a, protocol, &mine).await;
            assert_eq!(got.is_ok(), go_ok, "pozivatelj {reply}: {got:?}");
            if let Ok(nonce) = got {
                assert_eq!(nonce, n);
            }
            drop(a);
            let _ = peer.await;
        }

        // The caller's commitment and reveal to the listener.
        let listener = [
            (r#"{"obveza":"{O}"}"#, r#"{"broj":"{N}"}"#, true),
            (
                r#"{"obveza":"{O}","broj":"AA=="}"#,
                r#"{"broj":"{N}"}"#,
                true,
            ),
            (r#"{"obveza":"{O}","broj":""}"#, r#"{"broj":"{N}"}"#, true),
            (
                r#"{"obveza":"{O}","broj":"{N}"}"#,
                r#"{"broj":"{N}"}"#,
                true,
            ),
            (
                r#"{"obveza":"{O}"}"#,
                r#"{"obveza":"AA==","broj":"{N}"}"#,
                true,
            ),
            (r#"{"obveza":"{O}"}"#, r#"{"obveza":"","broj":"{N}"}"#, true),
            (
                r#"{"obveza":"{O}"}"#,
                r#"{"obveza":"{O}","broj":"{N}"}"#,
                true,
            ),
            (r#"{"OBVEZA":"{O}"}"#, r#"{"BROJ":"{N}"}"#, true),
            (r#"{"obveza":"AA=="}"#, r#"{"broj":"{N}"}"#, false),
            (r#"{"obveza":"{O}"}"#, r#"{"broj":"{W}"}"#, false),
            (
                r#"{"obveza":"{O}","obveza":null}"#,
                r#"{"broj":"{N}"}"#,
                false,
            ),
            (r#"{"broj":"{N}"}"#, r#"{"broj":"{N}"}"#, false),
        ];
        for (commit, reveal, go_ok) in listener {
            let (commit, reveal) = (fill(commit), fill(reveal));
            let (mut a, mut b) = tokio::io::duplex(16 * 1024);
            let peer = {
                let (commit, reveal) = (commit.clone(), reveal.clone());
                tokio::spawn(async move {
                    let _ = write_frame_async(&mut b, commit.as_bytes(), MAX_SAS_MSG_LEN).await;
                    let _ = read_frame_async(&mut b, MAX_SAS_MSG_LEN).await;
                    let _ = write_frame_async(&mut b, reveal.as_bytes(), MAX_SAS_MSG_LEN).await;
                })
            };
            let got = negotiate_sas_listener_async(&mut a, protocol, &mine).await;
            assert_eq!(got.is_ok(), go_ok, "slusalica {commit} {reveal}: {got:?}");
            if let Ok(nonce) = got {
                assert_eq!(nonce, n);
            }
            drop(a);
            let _ = peer.await;
        }
    }

    #[test]
    fn pairing_wire_vectors_match_byte_for_byte() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../vektori/vektori-zice.json"))
                .expect("vektori-zice.json");
        let up = &v["uparivanje"];

        let hello_json = up["hello"].as_str().unwrap();
        let hello: PairHello = serde_json::from_str(hello_json).unwrap();
        assert_eq!(serde_json::to_string(&hello).unwrap(), hello_json);

        let obveza_json = up["porukaObveze"].as_str().unwrap();
        let obveza_msg: SasWireMessage = serde_json::from_str(obveza_json).unwrap();
        assert_eq!(serde_json::to_string(&obveza_msg).unwrap(), obveza_json);

        let broj_json = up["porukaBroja"].as_str().unwrap();
        let broj_msg: SasWireMessage = serde_json::from_str(broj_json).unwrap();
        assert_eq!(serde_json::to_string(&broj_msg).unwrap(), broj_json);

        let potvrda_json = up["potvrda"].as_str().unwrap();
        let potvrda_msg: PairConfirm = serde_json::from_str(potvrda_json).unwrap();
        assert_eq!(serde_json::to_string(&potvrda_msg).unwrap(), potvrda_json);
    }

    #[tokio::test]
    async fn pairing_accepts_client_without_alpn_over_line_json() {
        use crate::identity::{cert_cn_for_protocol, generate_signing_key};
        use crate::tls::{DynamicCertResolver, build_client_config_with_resolver};
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        let sk_srv = generate_signing_key();
        let sk_cli = generate_signing_key();
        let id_srv = PairIdentity {
            protocol: "gocop".to_owned(),
            device_id: "srv".to_owned(),
            name: "Posluzitelj".to_owned(),
            version: "1.0.0".to_owned(),
            meta: BTreeMap::new(),
        };
        let id_cli = PairIdentity {
            protocol: "gocop".to_owned(),
            device_id: "cli".to_owned(),
            name: "Klijent".to_owned(),
            version: "1.0.0".to_owned(),
            meta: BTreeMap::new(),
        };

        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let sk_s = sk_srv.clone();
        let id_s = id_srv.clone();
        let srv = tokio::spawn(async move {
            let pending = accept_pairing_on(s_io, None, &sk_s, &id_s)
                .await
                .expect("accept without ALPN");
            assert!(pending.line_json);
            let sas = pending.sas().to_owned();
            let res = pending
                .finish(true, Some(&serde_json::json!({"ok": 1})))
                .await
                .expect("srv finish");
            (sas, res)
        });

        let resolver = DynamicCertResolver::new(sk_cli.clone(), "gocop", None).unwrap();
        let (cfg, state) = build_client_config_with_resolver(resolver, "gocop", b"", None).unwrap();
        let sni = ServerName::try_from(cert_cn_for_protocol("gocop")).unwrap();
        let tls_cli = TlsConnector::from(cfg)
            .connect(sni, c_io)
            .await
            .expect("connect without ALPN");
        let verified = state.take_verified(None).unwrap();
        assert_eq!(tls_cli.get_ref().1.alpn_protocol(), None);

        let pending_cli = complete_pairing_handshake(
            tls_cli,
            sk_cli.verifying_key().to_bytes(),
            verified.public_key,
            None,
            &id_cli,
            true,
            true,
        )
        .await
        .expect("cli handshake");
        let cli_sas = pending_cli.sas().to_owned();
        let cli_res = pending_cli
            .finish(true, Some(&serde_json::json!({"ok": 2})))
            .await
            .expect("cli finish");

        let (srv_sas, srv_res) = srv.await.unwrap();
        assert_eq!(cli_sas, srv_sas);
        assert!(cli_res.approved);
        assert!(srv_res.approved);
        assert_eq!(
            srv_res
                .payload
                .map(|p| serde_json::from_slice::<serde_json::Value>(p.as_bytes()).unwrap()),
            Some(serde_json::json!({"ok": 2}))
        );
        assert_eq!(
            cli_res
                .payload
                .map(|p| serde_json::from_slice::<serde_json::Value>(p.as_bytes()).unwrap()),
            Some(serde_json::json!({"ok": 1}))
        );
    }

    fn slot_identity(device_id: &str) -> PairIdentity {
        PairIdentity {
            protocol: "probna-mreza".to_owned(),
            device_id: device_id.to_owned(),
            name: device_id.to_owned(),
            version: "0.1.0".to_owned(),
            meta: BTreeMap::new(),
        }
    }

    async fn waiting_slot(device_id: &str) -> (PairingSessionSlot, SocketAddr) {
        let slot = PairingSessionSlot::new();
        let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
        let snap = slot
            .start_listening(any_port, generate_signing_key(), slot_identity(device_id))
            .await
            .expect("listen");
        let port = snap.listen_port.expect("port");
        (slot, SocketAddr::from(([127, 0, 0, 1], port)))
    }

    async fn dial_from(
        slot: &PairingSessionSlot,
        id: &str,
        addr: SocketAddr,
    ) -> Result<PairSlotSnapshot, String> {
        slot.dial(addr, generate_signing_key(), slot_identity(id))
            .await
    }

    async fn on_decision(slot: &PairingSessionSlot) -> PairSlotSnapshot {
        for _ in 0..1000 {
            let snap = slot.snapshot();
            if snap.pending {
                return snap;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no pairing came up for decision");
    }

    /// Approves on `slot` and says whether the other side approved as well.
    async fn approve(slot: &PairingSessionSlot) -> bool {
        let sas = slot.snapshot().sas.expect("sas");
        let pending = slot.take_pending(&sas).expect("pending");
        timeout(
            Duration::from_secs(30),
            pending.finish::<serde_json::Value>(true, None),
        )
        .await
        .expect("decision within 30 s")
        .expect("finish")
        .approved
    }

    /// Forwards one connection to `target`. Nothing passes before `release` is sent.
    async fn held_link(
        target: SocketAddr,
    ) -> (SocketAddr, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let (connected_tx, connected) = oneshot::channel();
        let (release, released) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut near, _) = listener.accept().await.unwrap();
            let _ = connected_tx.send(());
            let _ = released.await;
            let mut far = TcpStream::connect(target).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
        });
        (addr, connected, release)
    }

    #[tokio::test]
    async fn slot_gives_the_pairing_only_for_the_code_that_was_seen() {
        let (a, addr) = waiting_slot("a").await;
        assert_eq!(
            a.take_pending("000000").unwrap_err(),
            PairingError::NoPendingPairing
        );
        let b = PairingSessionSlot::new();
        dial_from(&b, "b", addr).await.expect("dial");
        let before = on_decision(&a).await;
        assert!(!before.waiting);
        let sas = before.sas.clone().unwrap();
        for wrong in [String::new(), format!("{sas}0"), format!("x{}", &sas[1..])] {
            assert_eq!(a.take_pending(&wrong).unwrap_err(), PairingError::OtherCode);
            assert_eq!(a.snapshot(), before);
        }
        let (on_a, on_b) = tokio::join!(approve(&a), approve(&b));
        assert!(on_a && on_b);
    }

    #[tokio::test]
    async fn slot_never_replaces_a_pairing_that_waits_for_a_decision() {
        let (a, addr_a) = waiting_slot("a").await;
        let b = PairingSessionSlot::new();
        dial_from(&b, "b", addr_a).await.expect("dial");
        let before = on_decision(&a).await;
        let (_c, addr_c) = waiting_slot("c").await;
        assert_eq!(
            dial_from(&a, "a", addr_c).await.unwrap_err(),
            PairingError::AlreadyPairing.to_string()
        );
        let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
        assert_eq!(
            a.start_listening(any_port, generate_signing_key(), slot_identity("a"))
                .await
                .unwrap_err(),
            PairingError::AlreadyPairing.to_string()
        );

        // a pairing that comes from the last wait is refused as well
        let (d, addr_d) = waiting_slot("d").await;
        let late = dial_pairing(addr_d, &generate_signing_key(), &slot_identity("a"))
            .await
            .expect("dial");
        let refused = {
            let mut guard = a.inner.lock().unwrap();
            let last = guard.generation;
            guard.put_up_for_decision(last, ActivePendingPairing::Dialed(late), &Handle::current())
        };
        reject_pending_in_background(refused.expect("refused"));
        assert_eq!(a.snapshot(), before);
        on_decision(&d).await;
        assert!(!approve(&d).await);
    }

    #[tokio::test]
    async fn slot_dial_stops_waiting_at_once_and_yields_to_a_newer_call() {
        let (a, addr_a) = waiting_slot("a").await;
        let (b, addr_b) = waiting_slot("b").await;
        let (slow_b, connected, release) = held_link(addr_b).await;
        let first = tokio::spawn({
            let a = a.clone();
            async move { dial_from(&a, "a", slow_b).await }
        });
        connected.await.unwrap();
        assert!(!a.snapshot().waiting);

        // the same address again: refused, and the first call goes on
        assert_eq!(
            dial_from(&a, "a", slow_b).await.unwrap_err(),
            PairingError::AlreadyPairing.to_string()
        );
        // nothing waits, so stopping does not touch the call either
        a.stop_listening();

        // another address replaces it, and the waiting that was stopped takes no call
        let (c, addr_c) = waiting_slot("c").await;
        dial_from(&a, "a", addr_c).await.expect("newer call");
        let before = a.snapshot();
        assert_eq!(before.peer_device_id.as_deref(), Some("c"));
        let late = PairingSessionSlot::new();
        assert!(dial_from(&late, "late", addr_a).await.is_err());

        release.send(()).unwrap();
        assert_eq!(
            first.await.unwrap().unwrap_err(),
            PairingError::Superseded.to_string()
        );
        assert_eq!(a.snapshot(), before);
        on_decision(&b).await;
        assert!(!approve(&b).await);
        drop(c);
    }

    #[tokio::test]
    async fn slot_second_call_to_the_same_address_leaves_the_first_one_to_succeed() {
        let a = PairingSessionSlot::new();
        let (b, addr_b) = waiting_slot("b").await;
        let (slow_b, connected, release) = held_link(addr_b).await;
        let first = tokio::spawn({
            let a = a.clone();
            async move { dial_from(&a, "a", slow_b).await }
        });
        connected.await.unwrap();
        assert!(dial_from(&a, "a", slow_b).await.is_err());
        a.stop_listening();
        release.send(()).unwrap();
        let on_a = first.await.unwrap().expect("first call");
        assert_eq!(on_a.sas, on_decision(&b).await.sas);
    }

    #[tokio::test]
    async fn slot_call_dropped_midway_leaves_the_address_free() {
        let a = PairingSessionSlot::new();
        let (_b, addr_b) = waiting_slot("b").await;
        let (slow_b, connected, _release) = held_link(addr_b).await;
        let first = tokio::spawn({
            let a = a.clone();
            async move { dial_from(&a, "a", slow_b).await }
        });
        connected.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(a.inner.lock().unwrap().dialing.is_none());
    }

    /// The end of a replaced call does not free the address of the call that replaced it.
    #[tokio::test]
    async fn slot_replaced_call_leaves_the_address_of_the_newer_one_taken() {
        let a = PairingSessionSlot::new();
        let (_b, addr_b) = waiting_slot("b").await;
        let mut calls = Vec::new();
        for _ in 0..2 {
            let (addr, connected, release) = held_link(addr_b).await;
            let call = tokio::spawn({
                let a = a.clone();
                async move { dial_from(&a, "a", addr).await }
            });
            connected.await.unwrap();
            calls.push((addr, call, release));
        }
        let (newer, _newer_call, _release) = calls.pop().unwrap();
        let (_, replaced, _held) = calls.pop().unwrap();
        replaced.abort();
        assert!(replaced.await.unwrap_err().is_cancelled());
        let again = timeout(Duration::from_secs(5), dial_from(&a, "a", newer)).await;
        assert_eq!(
            again.expect("refused at once").unwrap_err(),
            PairingError::AlreadyPairing.to_string()
        );
    }

    /// An application may stop from a thread that knows nothing of Tokio. The pairing on
    /// decision is refused on both sides and the slot can wait again.
    #[tokio::test]
    async fn slot_can_be_stopped_from_a_plain_thread() {
        let (a, addr_a) = waiting_slot("a").await;
        let b = PairingSessionSlot::new();
        dial_from(&b, "b", addr_a).await.expect("dial");
        on_decision(&a).await;
        let stopped = std::thread::spawn({
            let a = a.clone();
            move || a.stop_listening()
        })
        .join()
        .expect("stop outside the runtime");
        assert!(!stopped.pending && !stopped.waiting);
        assert_eq!(a.snapshot(), stopped);
        assert!(!approve(&b).await);

        let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
        let again = a
            .start_listening(any_port, generate_signing_key(), slot_identity("a"))
            .await
            .expect("wait again");
        assert!(again.waiting);
    }

    #[tokio::test]
    async fn slot_refuses_a_call_that_arrives_as_the_wait_is_stopped() {
        let (a, _) = waiting_slot("a").await;
        let last = a.inner.lock().unwrap().generation;
        a.stop_listening();
        let (b, addr_b) = waiting_slot("b").await;
        let arrived = dial_pairing(addr_b, &generate_signing_key(), &slot_identity("a"))
            .await
            .expect("dial");
        let refused = a.inner.lock().unwrap().put_up_for_decision(
            last,
            ActivePendingPairing::Dialed(arrived),
            &Handle::current(),
        );
        reject_pending_in_background(refused.expect("refused"));
        assert!(!a.snapshot().pending && !a.snapshot().waiting);
        on_decision(&b).await;
        assert!(!approve(&b).await);
    }
}
