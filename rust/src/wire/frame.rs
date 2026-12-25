use std::fmt;
use std::future::Future;
use std::io::{Read, Write};
use std::time::Duration;

pub const DEFAULT_MAX_FRAME_LEN: usize = 64 * 1024;
pub const MAX_DATA_FRAME_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    TooLarge { len: usize, max: usize },
    Io(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, max } => {
                write!(f, "okvir je prevelik ({len} B > max {max} B)")
            }
            Self::Io(e) => write!(f, "I/O greska okvira: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_len: usize,
) -> Result<(), FrameError> {
    if payload.len() > max_len {
        return Err(FrameError::TooLarge {
            len: payload.len(),
            max: max_len,
        });
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len_be)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    writer
        .write_all(payload)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    Ok(())
}

pub fn read_frame<R: Read>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, FrameError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(FrameError::TooLarge { len, max: max_len });
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    Ok(buf)
}

pub async fn write_frame_async<W>(
    writer: &mut W,
    payload: &[u8],
    max_len: usize,
) -> Result<(), FrameError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    if payload.len() > max_len {
        return Err(FrameError::TooLarge {
            len: payload.len(),
            max: max_len,
        });
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len_be)
        .await
        .map_err(|e| FrameError::Io(e.to_string()))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| FrameError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| FrameError::Io(e.to_string()))?;
    Ok(())
}

pub async fn read_frame_async<R>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, FrameError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| FrameError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(FrameError::TooLarge { len, max: max_len });
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| FrameError::Io(e.to_string()))?;
    Ok(buf)
}

/// Failure of a frame exchange with an idle deadline.
#[derive(Debug)]
pub(crate) enum IdleFrameError {
    /// No bytes moved for the whole idle period.
    Idle,
    Frame(FrameError),
}

impl From<FrameError> for IdleFrameError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

/// Runs one I/O step that must finish within `idle`.
async fn within_idle<T>(
    idle: Duration,
    step: impl Future<Output = std::io::Result<T>>,
) -> Result<T, IdleFrameError> {
    match tokio::time::timeout(idle, step).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(FrameError::Io(e.to_string()).into()),
        Err(_) => Err(IdleFrameError::Idle),
    }
}

/// [`write_frame_async`] whose deadline restarts every time bytes move, so a
/// slow link gets a large frame through and a stalled peer does not.
pub(crate) async fn write_frame_idle_async<W>(
    writer: &mut W,
    payload: &[u8],
    max_len: usize,
    idle: Duration,
) -> Result<(), IdleFrameError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    if payload.len() > max_len {
        return Err(FrameError::TooLarge {
            len: payload.len(),
            max: max_len,
        }
        .into());
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    for mut rest in [len_be.as_slice(), payload] {
        while !rest.is_empty() {
            let n = within_idle(idle, writer.write(rest)).await?;
            if n == 0 {
                return Err(FrameError::Io("veza vise ne prima podatke".to_owned()).into());
            }
            rest = &rest[n..];
        }
    }
    within_idle(idle, writer.flush()).await
}

/// [`read_frame_async`] whose deadline restarts every time bytes arrive.
pub(crate) async fn read_frame_idle_async<R>(
    reader: &mut R,
    max_len: usize,
    idle: Duration,
) -> Result<Vec<u8>, IdleFrameError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    read_exact_idle(reader, &mut len_buf, idle).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(FrameError::TooLarge { len, max: max_len }.into());
    }
    let mut buf = vec![0u8; len];
    read_exact_idle(reader, &mut buf, idle).await?;
    Ok(buf)
}

async fn read_exact_idle<R>(
    reader: &mut R,
    buf: &mut [u8],
    idle: Duration,
) -> Result<(), IdleFrameError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut filled = 0;
    while filled < buf.len() {
        let n = within_idle(idle, reader.read(&mut buf[filled..])).await?;
        if n == 0 {
            let eof = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
            return Err(FrameError::Io(eof.to_string()).into());
        }
        filled += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_and_pre_allocation_limit() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"ok\":true}", DEFAULT_MAX_FRAME_LEN).expect("write");
        let mut cur = Cursor::new(buf);
        let decoded = read_frame(&mut cur, DEFAULT_MAX_FRAME_LEN).expect("read");
        assert_eq!(decoded, b"{\"ok\":true}");

        // Header claims 64 KiB + 1 bytes without body: rejected before allocating body
        let mut oversized = ((DEFAULT_MAX_FRAME_LEN as u32) + 1).to_be_bytes().to_vec();
        oversized.extend_from_slice(b"abc");
        let mut cur2 = Cursor::new(oversized);
        assert!(matches!(
            read_frame(&mut cur2, DEFAULT_MAX_FRAME_LEN),
            Err(FrameError::TooLarge { .. })
        ));
    }
}
