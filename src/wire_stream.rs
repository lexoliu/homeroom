//! Async stream framing helpers shared across native (`http-kit-h3`, `zenwave`
//! `quinn`) and WebAssembly (`zenwave` browser `WebTransport`) transports.
//!
//! Every Home Room WebTransport stream begins with a 1-byte [`StreamKind`] tag
//! followed by length-prefixed `postcard` messages (or a [`BulkTransferHeader`]
//! followed by raw payload bytes).

use futures_io::{AsyncRead, AsyncWrite};
use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
use serde::{Serialize, de::DeserializeOwned};

use crate::protocol::{MAX_CONTROL_FRAME_LEN, ProtocolError, StreamKind, encode_length_prefixed};
use crate::session::SessionError;

/// Writes the leading 1-byte [`StreamKind`] tag onto a freshly opened stream.
///
/// # Errors
///
/// Returns [`SessionError::Transport`] on stream write failure.
pub async fn write_stream_kind<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: StreamKind,
) -> Result<(), SessionError> {
    writer
        .write_all(&[kind as u8])
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))
}

/// Reads and validates the leading 1-byte [`StreamKind`] tag from an accepted stream.
///
/// # Errors
///
/// Returns [`SessionError::Transport`] on EOF/I/O failure or
/// [`SessionError::Protocol`] if the tag is unknown.
pub async fn read_stream_kind<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<StreamKind, SessionError> {
    let mut tag = [0u8; 1];
    reader
        .read_exact(&mut tag)
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))?;
    Ok(StreamKind::try_from(tag[0])?)
}

/// Serializes `msg` as a 4-byte little-endian length-prefixed `postcard` frame
/// and flushes it onto `writer`.
///
/// # Errors
///
/// Returns [`SessionError::Protocol`] if encoding fails or exceeds
/// [`MAX_CONTROL_FRAME_LEN`], or [`SessionError::Transport`] on I/O failure.
pub async fn write_framed<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), SessionError> {
    let bytes = encode_length_prefixed(msg)?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))
}

/// Reads one 4-byte little-endian length-prefixed `postcard` frame from `reader`.
///
/// # Errors
///
/// Returns [`SessionError::Transport`] on EOF/I/O failure or
/// [`SessionError::Protocol`] if the frame exceeds [`MAX_CONTROL_FRAME_LEN`] or
/// fails deserialization.
pub async fn read_framed<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, SessionError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            size: len,
            max: MAX_CONTROL_FRAME_LEN,
        }
        .into());
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|err| SessionError::Transport(err.to_string()))?;
    postcard::from_bytes(&payload)
        .map_err(|err| SessionError::Protocol(ProtocolError::Codec(err.to_string())))
}

#[cfg(test)]
mod tests {
    use futures_util::io::Cursor;

    use super::*;
    use crate::protocol::{ControlMessage, KeyframeReason};

    #[test]
    fn stream_kind_and_framed_messages_round_trip() {
        futures_lite::future::block_on(async {
            let mut wire = Vec::new();
            write_stream_kind(&mut wire, StreamKind::Control)
                .await
                .unwrap();
            let m1 = ControlMessage::Ping {
                nonce: 42,
                sent_us: 123_456,
            };
            let m2 =
                ControlMessage::RequestKeyframe(KeyframeReason::PacketLoss { lost_frame_id: 99 });
            write_framed(&mut wire, &m1).await.unwrap();
            write_framed(&mut wire, &m2).await.unwrap();

            let mut reader = Cursor::new(wire);
            assert_eq!(
                read_stream_kind(&mut reader).await.unwrap(),
                StreamKind::Control
            );
            assert_eq!(
                read_framed::<_, ControlMessage>(&mut reader).await.unwrap(),
                m1
            );
            assert_eq!(
                read_framed::<_, ControlMessage>(&mut reader).await.unwrap(),
                m2
            );
        });
    }
}
