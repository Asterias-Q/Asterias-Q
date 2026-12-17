// TCP message transport — length-prefixed frames carrying postcard-encoded Messages.
//
// Frame layout: 4-byte big-endian message length, followed by N bytes of
// postcard-encoded Message.  Max message size is 4 MiB.

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, ToSocketAddrs},
};

use crate::message::{Message, PeerId};

const MAX_MSG_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec error: {0}")]
    Codec(#[from] postcard::Error),
    #[error("message too large ({0} bytes)")]
    TooLarge(usize),
    #[error("connection closed")]
    Closed,
}

pub struct FramedReader {
    pub(crate) inner: tokio::net::tcp::OwnedReadHalf,
}

pub struct FramedWriter {
    pub(crate) inner: tokio::net::tcp::OwnedWriteHalf,
}

/// Split a TcpStream into a framed reader/writer pair.
pub fn split(stream: TcpStream) -> (FramedReader, FramedWriter) {
    let (r, w) = stream.into_split();
    (FramedReader { inner: r }, FramedWriter { inner: w })
}

/// Derive a deterministic PeerId from a socket address.
pub fn peer_id_from_addr(addr: &std::net::SocketAddr) -> PeerId {
    use sha3::{
        digest::{ExtendableOutput, Update, XofReader},
        Shake256,
    };
    let mut h = Shake256::default();
    h.update(addr.to_string().as_bytes());
    let mut b = [0u8; 32];
    h.finalize_xof().read(&mut b);
    PeerId(b)
}

impl FramedReader {
    pub async fn recv(&mut self) -> Result<Message, TransportError> {
        let mut len_buf = [0u8; 4];
        match self.inner.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(TransportError::Closed);
            }
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_MSG_BYTES {
            return Err(TransportError::TooLarge(len));
        }
        let mut buf = vec![0u8; len];
        self.inner.read_exact(&mut buf).await?;
        postcard::from_bytes(&buf).map_err(Into::into)
    }
}

impl FramedWriter {
    pub async fn send(&mut self, msg: &Message) -> Result<(), TransportError> {
        let bytes = postcard::to_allocvec(msg).map_err(TransportError::Codec)?;
        let len   = (bytes.len() as u32).to_be_bytes();
        self.inner.write_all(&len).await?;
        self.inner.write_all(&bytes).await?;
        Ok(())
    }
}

/// Dial an outbound TCP connection and return a framed reader/writer.
pub async fn connect(
    addr: impl ToSocketAddrs,
) -> Result<(FramedReader, FramedWriter), TransportError> {
    let stream = TcpStream::connect(addr).await?;
    Ok(split(stream))
}
