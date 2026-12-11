use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn unsafe_read<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut buf = [0; 4];
    tokio::select! {
        _ = reader.read_exact(&mut buf) => {},
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn unsafe_write<W: AsyncWrite + Unpin>(writer: &mut W) {
    tokio::select! {
        _ = writer.write_all(b"four") => {},
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn safe_pinned<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut buf = [0; 4];
    let fut = reader.read_exact(&mut buf);
    tokio::pin!(fut);
    tokio::select! {
        _ = &mut fut => {},
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn adjacent_reads<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut bytes = Vec::new();
    tokio::select! {
        _ = reader.read_to_end(&mut bytes) => {},
        _ = std::future::pending::<()>() => {},
    }
    let mut text = String::new();
    tokio::select! {
        _ = reader.read_to_string(&mut text) => {},
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn adjacent_write_buf<W: AsyncWrite + Unpin>(writer: &mut W) {
    let mut bytes: &[u8] = b"four";
    tokio::select! {
        _ = writer.write_all_buf(&mut bytes) => {},
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn safe_handler<W: AsyncWrite + Unpin>(writer: &mut W) {
    tokio::select! {
        _ = std::future::ready(()) => { writer.write_all(b"done").await.unwrap(); },
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn safe_plain_call<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).await.unwrap();
}

pub async fn timeout_read<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut buf = [0; 4];
    tokio::select! {
        _ = tokio::time::timeout(std::time::Duration::from_secs(1), reader.read_exact(&mut buf)) => {},
        _ = std::future::pending::<()>() => {},
    }
}

pub async fn async_block_read<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut buf = [0; 4];
    tokio::select! {
        _ = async { reader.read_exact(&mut buf).await } => {},
        _ = std::future::pending::<()>() => {},
    }
}
