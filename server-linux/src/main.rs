use std::error::Error;
use std::net::{SocketAddr, Ipv4Addr};
use tokio::net::UdpSocket;
use tokio_tun::TunBuilder;
use std::sync::Arc;
use tokio::sync::RwLock;
use std::collections::HashMap;

// Используем чистый ChaCha20 без Poly1305, чтобы совпасть с Си-клиентом
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::cipher::generic_array::GenericArray;

// Твой легендарный ключ
const CHACHA_KEY: &[u8; 32] = b"RA_EBET_fsb_NE_SHADNO!!suki_blya";
const NONCE_SIZE: usize = 12;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    println!("Kal is flying. Synapse VPN Engine started!");
    
    // Создаем туннель. Клиенты будут получать IP из этой подсети (например, 10.0.0.2, 10.0.0.3)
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

    // Ключ мапы должен быть ВИРТУАЛЬНЫМ IP клиента (10.0.0.X), чтобы роутить пакеты обратно из интернета
    let routing_table = Arc::new(RwLock::new(HashMap::<Ipv4Addr, SocketAddr>::new()));
    
    let key = GenericArray::from_slice(CHACHA_KEY);

    let socket_rx = socket.clone();
    let routing_table_rx = routing_table.clone();

    // --- ПОТОК ВХОДЯЩЕГО ТРАФИКА (ОТ КЛИЕНТА В ИНТЕРНЕТ) ---
    let rx_task = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        use tokio::io::AsyncWriteExt;
        loop {
            match socket_rx.recv_from(&mut buf).await {
                Ok((len, src_addr)) => {
                    // Пакет должен быть как минимум больше 12 байт Nonce
                    if len < NONCE_SIZE {
                        continue;
                    }

                    // Разделяем на 12 байт Nonce и зашифрованный оригинальный пакет
                    let (nonce_bytes, ciphertext_bytes) = buf[..len].split_at(NONCE_SIZE);
                    let nonce = GenericArray::from_slice(nonce_bytes);

                    let mut packet_data = ciphertext_bytes.to_vec();

                    // Инициализируем чистый потоковый шифр ChaCha20 со счетчиком 0
                    let mut cipher = ChaCha20::new(key, nonce);
                    
                    // Расшифровываем прямо в векторе (XOR-модификация)
                    cipher.apply_keystream(&mut packet_data);

                    // Проверяем, что внутри лежит валидный IP пакет (минимум 20 байт заголовка IPv4)
                    if packet_data.len() >= 20 {
                        // ВАЖНО: Нам нужен Виртуальный Внутренний IP клиента (Src IP внутри зашифрованного пакета)
                        // Он находится в байтах 12, 13, 14, 15 оригинального IP-заголовка пакета
                        let virtual_src_ip = Ipv4Addr::new(packet_data[12], packet_data[13], packet_data[14], packet_data[15]);
                        
                        // Связываем его виртуальный IP (например 10.0.0.2) с его реальным SocketAddr (IP:Порт провайдера)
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

                        // Кидаем зашифрованный UDP пакет обратно на комп клиента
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
