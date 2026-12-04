use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;

use crate::error::Result;

pub async fn relay(mut client: TcpStream, mut remote: TcpStream) -> Result<(u64, u64)> {
    Ok(copy_bidirectional(&mut client, &mut remote).await?)
}
