//! Shared pieces of the fuzz targets: one runtime, a stream that gives the fuzzer's bytes,
//! keys and names from the shared vectors, and the check that a message read and written
//! again reads the same.

use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::Value;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use syncnet::wire::go_json::to_go_json_vec;
use syncnet::wire::go_text::{self, GoRead};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder, Runtime};

/// Runs `f` to the end on one runtime (one thread, with timers), the same for every input.
pub fn block_on<F: Future>(f: F) -> F::Output {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
    })
    .block_on(f)
}

/// A stream for the readers: it gives the fuzzer's bytes and then the end, and keeps what
/// is written to it. It never waits, so no timeout of the readers runs out.
#[derive(Debug, Clone)]
pub struct Stream {
    input: Arc<[u8]>,
    pos: usize,
    written: Arc<Mutex<Vec<u8>>>,
}

impl Stream {
    pub fn new(input: &[u8]) -> Self {
        Self {
            input: input.into(),
            pos: 0,
            written: Arc::default(),
        }
    }

    /// What has been written so far (shared with the clones of this stream).
    pub fn written(&self) -> Vec<u8> {
        self.written.lock().expect("written").clone()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let rest = &self.input[self.pos..];
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.lock().expect("written").extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The shared wire vectors (`vektori/vektori-zice.json`).
pub fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        serde_json::from_str(include_str!("../../../vektori/vektori-zice.json"))
            .expect("vektori-zice.json")
    })
}

/// The shared conversation vectors (`vektori/vektori-razgovora.json`).
pub fn conversation_vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        serde_json::from_str(include_str!("../../../vektori/vektori-razgovora.json"))
            .expect("vektori-razgovora.json")
    })
}

/// A text of the conversation vectors: `section.name`.
pub fn conversation(section: &str, name: &str) -> &'static str {
    conversation_vectors()[section][name]
        .as_str()
        .unwrap_or_else(|| panic!("{section}.{name}"))
}

/// A value of `ulaz` in the vectors, as text.
pub fn input(name: &str) -> &'static str {
    vectors()["ulaz"][name].as_str().expect(name)
}

/// The protocol name of the vectors.
pub fn protocol() -> &'static str {
    input("protokol")
}

/// The time of the vectors (Unix seconds).
pub fn time() -> i64 {
    vectors()["ulaz"]["vrijeme"].as_i64().expect("vrijeme")
}

/// The key from a seed of the vectors (`sjemeA`, `sjemeB`, `sjemeMreze`).
pub fn key(seed: &str) -> SigningKey {
    let bytes: [u8; 32] = hex::decode(input(seed))
        .expect("hex")
        .try_into()
        .expect("32 B");
    SigningKey::from_bytes(&bytes)
}

/// Bytes from the vectors written in hex.
pub fn input_hex(name: &str) -> Vec<u8> {
    hex::decode(input(name)).expect("hex")
}

/// A public key as the wire writes it.
pub fn b64(sk: &SigningKey) -> String {
    syncnet::identity::public_key_to_base64(sk.verifying_key().as_bytes())
}

/// Splits off the first byte, the choice of what a target does with the rest.
pub fn choice(data: &[u8]) -> Option<(u8, &[u8])> {
    data.split_first().map(|(c, rest)| (*c, rest))
}

/// A message written as Go writes it, read again and written again, must come out the
/// same: what one side forwards is what it read. A message that cannot be written (as in
/// Go, see the reader) is left alone.
pub fn written_reads_the_same<T: GoRead + Serialize>(m: &T) -> Option<T> {
    let w1 = to_go_json_vec(m).ok()?;
    let again: T = go_text::from_slice(&w1).unwrap_or_else(|e| {
        panic!(
            "napisana poruka se ne čita: {e}\n{}",
            String::from_utf8_lossy(&w1)
        )
    });
    let w2 = to_go_json_vec(&again).expect("pročitano iz napisanog mora se moći napisati");
    assert_eq!(
        String::from_utf8_lossy(&w1),
        String::from_utf8_lossy(&w2),
        "napisano, pročitano pa napisano nije isto"
    );
    assert_eq!(
        w1, w2,
        "napisano, pročitano pa napisano nije isto (bajtovi)"
    );
    Some(again)
}

/// Reads `T` as the wire reads it and checks [`written_reads_the_same`].
pub fn read_and_check<T: GoRead + Serialize>(bytes: &[u8]) -> Option<T> {
    let m: T = go_text::from_slice(bytes).ok()?;
    written_reads_the_same(&m);
    Some(m)
}
