# Synapse VPN: Custom Low-Level Network Encapsulation Engine

An educational, high-performance R&D virtual private network (VPN) engine designed to bypass strict network censorship and Deep Packet Inspection (DPI). The project features a hybrid architecture utilizing a low-level C++ network sniffer/redirector for Windows and a highly concurrent, asynchronous Rust backend for Linux nodes.

Instead of relying on standard virtual network interface card (TAP/TUN) drivers on the client side, this project hooks directly into the Windows network stack at the kernel level to capture and completely obfuscate target outbound packets.

## 🚀 Key Features

* **Kernel-Level Packet Interception:** Uses WinDivert layer under Windows to capture outbound TCP/HTTPS traffic (Port 443) smoothly before it hits network adapters.
* **Full Protocol Obfuscation:** The client encrypts the *entire* intercepted IPv4 + TCP packet (including all metadata, SNI headers, and target domains) into a raw byte stream using the stream cipher **ChaCha20**.
* **UDP Encapsulation (Tunneling):** Encrypted payloads are encapsulated into standard, legitimate UDP packets and routed directly to a trusted remote proxy node. To external observers or ISP firewalls, the traffic appears as static, unparseable UDP noise.
* **High-Performance Async Backend:** Fully asynchronous Linux server built with Rust and `tokio`, handling multi-threaded packet processing with zero-copy-oriented buffer slicing.
* **Dynamic Client Routing:** Real-time translation table built via thread-safe atomic data structures (`Arc<RwLock<HashMap>>`) mapping clients' internal virtual IPs to their active physical endpoints.
* **Anti-Replay Protection:** Unique packet counter mutation applied to the 12-byte initialization Nonce for every single encapsulated transaction.

## 🛠️ System Architecture Diagram

```text
[ Windows OS Applications ]
           │
     (Outbound HTTPS)
           ▼
┌───────────────────────────────────────┐
│ CLIENT (C++) + WinDivert Kernel Hook  │
├───────────────────────────────────────┤
│ 1. Intercepts raw TCP packet          │
│ 2. Encrypts entire packet (ChaCha20)  │
│ 3. Appends 12-byte incrementing Nonce │
│ 4. Generates fresh Outer IP/UDP head  │
└───────────────────────────────────────┘
           │
    (Obfuscated UDP)
           ▼
    [ ISP / DPI Firewall ]  <-- Sees only unparseable UDP bytes
           │
           ▼
┌───────────────────────────────────────┐
│ SERVER (Rust) on Linux VDS node       │
├───────────────────────────────────────┤
│ 1. Receives UDP Capsule               │
│ 2. Extracts Nonce & Decrypts Payload  │
│ 3. Tracks internal IP via RwLock map  │
│ 4. Writes raw IPv4 into Linux TUN     │
└───────────────────────────────────────┘
           │
           ▼
   [ Linux Kernel TUN ] ──► [ Target Server / Internet ]
```

## 💻 Tech Stack & Modules

* **Client:** C++17, Windows Sockets 2 (Winsock), WinDivert SDK.
* **Server:** Rust, Tokio (Async Runtime), Tokio-Tun (Virtual Interface management), ChaCha20 (Stream cipher core).

## 🔨 How to Build and Run

### 1. Windows Client
Make sure you have downloaded the `WinDivert.dll`, `WinDivert.lib`, and `windivert.h` from the official SDK and placed them inside the `client-windows/` directory.

1. Open the source directory in Visual Studio or compile via MSVC.
2. Link `Ws2_32.lib` and `WinDivert.lib`.
3. Run the compiled executable **as Administrator** (required by the WinDivert driver to open the kernel handle).

### 2. Linux Server
1. Navigate to the server folder:
   ```bash
   cd server-linux
   ```
2. Build the production binary:
   ```bash
   cargo build --release
   ```
3. Enable IP Forwarding on your Linux host:
   ```bash
   sudo sysctl -w net.ipv4.ip_forward=1
   ```
4. Run the engine with root privileges (required to provision `synapse_tun0` interface):
   ```bash
   sudo ./target/release/имя_твоего_проекта
   ```

## 📜 Disclaimer & Purpose
This software is developed strictly for educational and independent research purposes (R&D). It demonstrates low-level systems programming concepts, network protocols mechanics, and cryptography implementations.
