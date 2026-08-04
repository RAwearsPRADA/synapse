use std::error::Error;
use std::net::{SocketAddr, Ipv4Addr};
use tokio::net::UdpSocket;
use tokio_tun::TunBuilder;
use std::sync::Arc;
use tokio::sync::RwLock;
use std::collections::HashMap;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::cipher::generic_array::GenericArray;

const CHACHA_KEY: &[u8; 32] = b"RA_EBET_fsb_NE_SHADNO!!suki_blya";
const NONCE_SIZE: usize = 12;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    println!("Kal is flying. Synapse VPN Engine started!");
    
    let tun = TunBuilder::new()
        .name("synapse_tun0")
        .tap(false)
        .packet_info(false)
        .address("10.0.0.1".parse()?)
        .netmask("255.255.255.0".parse()?)
        .up()
        .try_build()?;

    let (mut tun_reader, mut tun_writer) = tokio::io::split(tun);

    let listen_port = 6113;
    let socket = UdpSocket::bind(format!("0.0.0.0:{}", listen_port)).await?;
    let socket = Arc::new(socket);

    let routing_table = Arc::new(RwLock::new(HashMap::<Ipv4Addr, SocketAddr>::new()));
    
    let key = GenericArray::from_slice(CHACHA_KEY);

    let socket_rx = socket.clone();
    let routing_table_rx = routing_table.clone();

    let rx_task = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        use tokio::io::AsyncWriteExt;
        loop {
            match socket_rx.recv_from(&mut buf).await {
                Ok((len, src_addr)) => {
                    if len < NONCE_SIZE {
                        continue;
                    }

                    let (nonce_bytes, ciphertext_bytes) = buf[..len].split_at(NONCE_SIZE);
                    let nonce = GenericArray::from_slice(nonce_bytes);

                    let mut packet_data = ciphertext_bytes.to_vec();

                    let mut cipher = ChaCha20::new(key, nonce);
                    
                    cipher.apply_keystream(&mut packet_data);

                    if packet_data.len() >= 20 {
                        let virtual_src_ip = Ipv4Addr::new(packet_data[12], packet_data[13], packet_data[14], packet_data[15]);
                        
                        routing_table_rx.write().await.insert(virtual_src_ip, src_addr);
                    }

                    if let Err(e) = tun_writer.write_all(&packet_data).await {
                        eprintln!("Writing to TUN error: {}", e);
                    }
                }
                Err(e) => eprintln!("UDP reading error: {}", e),
            }
        }
    });
    
    let socket_tx = socket.clone();
    let routing_table_tx = routing_table.clone();

    let tx_task = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        use tokio::io::AsyncReadExt;

        loop {
            match tun_reader.read(&mut buf).await {
                Ok(len) =>  {
                    if len < 20 { continue; }

                    let dest_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);

                    let table = routing_table_tx.read().await;
                    if let Some(&target_client) = table.get(&dest_ip) {
                        let mut plaintext = buf[..len].to_vec();

                        let mut nonce_bytes = [0u8; NONCE_SIZE];
                        if let Err(e) = bcrypt_rand(&mut nonce_bytes) {
                            eprintln!("Rand generation error: {}", e);
                            continue;
                        }
                        let nonce = GenericArray::from_slice(&nonce_bytes);

                        let mut cipher = ChaCha20::new(key, nonce);
                        cipher.apply_keystream(&mut plaintext);

                        let mut response = Vec::with_capacity(NONCE_SIZE + plaintext.len());
                        response.extend_from_slice(&nonce_bytes);
                        response.extend_from_slice(&plaintext);

                        if let Err(e) = socket_tx.send_to(&response, target_client).await {
                            eprintln!("Error sending response: {}", e);
                        }
                    }
                }
                Err(e) => eprintln!("TUN reading error: {}", e),
            }
        }
    });

    let _ = tokio::try_join!(rx_task, tx_task);
    Ok(())
}

fn bcrypt_rand(dest: &mut [u8]) -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Security::Cryptography::BCryptGenRandom;
        unsafe {
            BCryptGenRandom(std::ptr::null_mut(), dest.as_mut_ptr(), dest.len() as u32, 0x00000002);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom")?;
        f.read_exact(dest)?;
    }
    Ok(())
}
