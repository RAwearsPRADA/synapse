#define _WINSOCK_DEPRECATED_NO_WARNINGS 1 
#define WIN32_LEAN_AND_MEAN 1
#include <stdint.h>
#include <stdio.h>
#include <winsock2.h>
#include <windows.h>
#include "windivert.h"

constexpr auto BUFFER_SIZE = 4096;
constexpr auto SERVER_IP = "127.0.0.1";
constexpr auto SERVER_PORT = 6113;


#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "WinDivert.lib")


void chacha20_quarter_round(uint32_t* a, uint32_t* b, uint32_t* c, uint32_t* d) {
	*a += *b; *d ^= *a; *d = ROTL(*d, 16);
	*c += *d; *b ^= *c; *b = ROTL(*b, 12);
	*a += *b; *d ^= *a; *d = ROTL(*d, 8);
	*c += *d; *b ^= *c; *b = ROTL(*b, 7);
}

void chacha20_init_state(uint32_t state[16], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12]) {
	state[0] = 0x61707865;
	state[1] = 0x3320646e;
	state[2] = 0x79622d32;
	state[3] = 0x6b206574;

	for (unsigned char i = 0; i < 8; i++) {
		state[4 + i] = ((uint32_t)key[i * 4 + 0]) |
			((uint32_t)key[i * 4 + 1] << 8) |
			((uint32_t)key[i * 4 + 2] << 16) |
			((uint32_t)key[i * 4 + 3] << 24);
	}
	
	state[12] = counter;

	for (unsigned char i = 0; i < 3; i++) {
		state[13 + i] = ((uint32_t)nonce[i * 4 + 0]) |
			((uint32_t)nonce[i * 4 + 1] << 8) |
			((uint32_t)nonce[i * 4 + 2] << 16) |
			((uint32_t)nonce[i * 4 + 3] << 24);
	}
}

void chacha20_block(const uint32_t in_state[16], uint8_t out_block[64]) {
	uint32_t x[16];

	for (unsigned char i = 0; i < 16; i++) {
		x[i] = in_state[i];
	}

	for (unsigned char i = 0; i < 10; i++) {
		//column round
		chacha20_quarter_round(&x[0], &x[4], &x[8], &x[12]);
		chacha20_quarter_round(&x[1], &x[5], &x[9], &x[13]);
		chacha20_quarter_round(&x[2], &x[6], &x[10], &x[14]);
		chacha20_quarter_round(&x[3], &x[7], &x[11], &x[15]);
		//diagonal rount
		chacha20_quarter_round(&x[0], &x[5], &x[10], &x[15]);
		chacha20_quarter_round(&x[1], &x[6], &x[11], &x[12]);
		chacha20_quarter_round(&x[2], &x[7], &x[8], &x[13]);
		chacha20_quarter_round(&x[3], &x[4], &x[9], &x[14]);
	}
	for (unsigned char i = 0; i < 16; i++) {
		x[i] += in_state[i];
	}

	for (unsigned char i = 0; i < 16; i++) {
		out_block[i * 4 + 0] = (uint8_t)(x[i] & 0xFF);
		out_block[i * 4 + 1] = (uint8_t)((x[i] >> 8) & 0xFF);
		out_block[i * 4 + 2] = (uint8_t)((x[i] >> 16) & 0xFF);
		out_block[i * 4 + 3] = (uint8_t)((x[i] >> 24) & 0xFF);
	}
}


int main() {
	uint8_t SECRET_KEY[32] = {1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8};
	HANDLE handle;
	const char* filter = "outbound && tcp.DstPort == 443 && ip.DstAddr != 172.24.153.195";
	uint64_t packet_counter = 0;
	WINDIVERT_ADDRESS address;
	PWINDIVERT_IPHDR ip_header;

	WSADATA wsadata;
	if (WSAStartup(MAKEWORD(2, 2), &wsadata) != 0) {
		printf("[Winsock] Failed to init");
		return -1;
	}
	handle = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);
	if (handle == INVALID_HANDLE_VALUE) {
		printf("[WinDivert] Some error during starting: \n\n%lu", GetLastError());
		WSACleanup();
		return -1;
	}
	printf("[WinDivert] Engine started!\n\n");
	char original_packet[BUFFER_SIZE];
	UINT original_packet_length;
	char vpn_packet[BUFFER_SIZE + sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) + 12];
	SOCKET udp_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	struct sockaddr_in server_addr;


	while (TRUE) {
		if (!WinDivertRecv(handle, original_packet, sizeof(original_packet), &original_packet_length, &address)) {
			printf("[WinDivert] Failed to read packet: \n\n(%lu)\n\n", GetLastError());
			continue;
		}
		if (WinDivertHelperParsePacket(original_packet, original_packet_length, &ip_header, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)) {
			uint8_t nonce[12] = { 0 };
			packet_counter++;
			memcpy(nonce, &packet_counter, sizeof(packet_counter));

			uint8_t* encrypted_payload = (uint8_t*)(vpn_packet + sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) + 12);
			uint32_t state[16];
			uint8_t key_stream[64];
			uint32_t block_counter = 0;

			for (UINT i = 0; i < original_packet_length; i++) {
				UINT byte_in_block = i % 64;
				if (byte_in_block == 0) {
					chacha20_init_state(state, SECRET_KEY, block_counter, nonce);
					chacha20_block(state, key_stream);
					block_counter++;
				}
				encrypted_payload[i] = ((uint8_t*)original_packet)[i] ^ key_stream[byte_in_block];
			} 

			memcpy(vpn_packet + sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR), nonce, 12);

			PWINDIVERT_IPHDR new_ip = (PWINDIVERT_IPHDR)vpn_packet;
			PWINDIVERT_UDPHDR new_udp = (PWINDIVERT_UDPHDR)(vpn_packet + sizeof(WINDIVERT_IPHDR));

			new_ip->Version = 4;
			new_ip->HdrLength = 5; 
			new_ip->TOS = 0;
			new_ip->Id = htons(1);
			new_ip->FragOff0 = 0;
			new_ip->TTL = 128;
			new_ip->Protocol = IPPROTO_UDP; 
			new_ip->SrcAddr = ip_header->SrcAddr; 
			new_ip->DstAddr = inet_addr(SERVER_IP);  
			new_ip->Length = htons(original_packet_length + sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) + 12);

			new_udp->SrcPort = htons(65279); 
			new_udp->DstPort = htons(SERVER_PORT); 
			new_udp->Length = htons(original_packet_length + sizeof(WINDIVERT_UDPHDR) + 12);

			UINT total_vpn_len = original_packet_length + sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) + 12;

			WinDivertHelperCalcChecksums(vpn_packet, total_vpn_len, &address, 0);

			struct in_addr src, dst;
			src.s_addr = ip_header->SrcAddr;
			dst.s_addr = ip_header->DstAddr;
			printf("[TUNNEL] Encapsulated target: %s -> %s (Size: %u px) -> Sent to proxy %s:%d\n",
				inet_ntoa(src), inet_ntoa(dst), original_packet_length, SERVER_IP, SERVER_PORT);

			address.Outbound = 0;
			if (!WinDivertSend(handle, vpn_packet, total_vpn_len, NULL, &address)) {
				printf("[WinDivert] Failed to send encapsulated packet: %lu\n", GetLastError());
			}
		}
		printf("[WinDivert] Caught a packet\n\n");
	}
	WinDivertClose(handle);
	WSACleanup();
	return 0;
}
