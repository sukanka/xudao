use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};

use crate::error::Result;

pub async fn relay<A, B>(mut client: A, mut remote: B) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    Ok(copy_bidirectional(&mut client, &mut remote).await?)
}
