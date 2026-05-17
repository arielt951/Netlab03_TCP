#include <WinSock2.h>
#include <iostream>
#include <thread>
#include <chrono>
#include <string>

#include "NetlabTAU/include/L5/L5.h"
#include "NetlabTAU/include/L4/L4_TCP_impl.h"
#include "NetlabTAU/include/L3/L3_impl.h"
#include "NetlabTAU/include/L2/L2.h"
#include "NetlabTAU/include/L2/L2_ARP_impl.h"
#include "NetlabTAU/include/L1/NIC.h"

using namespace std;

/*****************************************************************************
 *  Helper: print a bold banner separating each test scenario.
 *****************************************************************************/
static void banner(const char* title)
{
	std::cout << "\n"
	          << "============================================================\n"
	          << "  " << title << "\n"
	          << "============================================================\n"
	          << std::endl;
}

/*****************************************************************************
 *  MAIN  — Lab 03 test scenarios
 *
 *  Required by the lab PDF:
 *    1. Connection establishment  (3-way handshake)
 *    2. Data transfer to local IP (client <-> server)
 *    3. Data transfer to external IP
 *    4. Large data transfer (>1500 B, TCP segmentation)
 *    5. Connection teardown       (FIN handshake)
 *****************************************************************************/
int main(int argc, char* argv[])
{
	/*======================================================================
	 *  NETWORK SETUP — identical topology for all scenarios
	 *    Client : 10.0.0.15 / bb:bb:bb:bb:bb:bb
	 *    Server : 10.0.0.10 / aa:aa:aa:aa:aa:aa
	 *    Gateway: 10.0.0.1  (for external-IP routing test)
	 *====================================================================*/

	std::cout << "[MAIN] Initializing network stack..." << std::endl;

	/* ---- Client ---- */
	inet_os inet_client = inet_os();
	NIC nic_client(inet_client,
	               "10.0.0.15",          /* IP             */
	               "bb:bb:bb:bb:bb:bb",  /* MAC            */
	               "10.0.0.1",           /* default gw     */
	               nullptr,              /* netmask        */
	               true,                 /* promiscuous    */
	               "ip src 10.0.0.10 or arp");  /* pcap filter */

	L2_impl  datalink_client(inet_client);
	L2_ARP_impl arp_client(inet_client, 10, 10000);

	inet_client.inetsw(new L3_impl(inet_client, 0, 0, 0), protosw::SWPROTO_IP);
	inet_client.inetsw(new L4_TCP_impl(inet_client), protosw::SWPROTO_TCP);
	inet_client.inetsw(
		new L3_impl(inet_client, SOCK_RAW, IPPROTO_RAW,
		            protosw::PR_ATOMIC | protosw::PR_ADDR),
		protosw::SWPROTO_IP_RAW);
	inet_client.domaininit();

	/* ---- Server ---- */
	inet_os inet_server = inet_os();
	NIC nic_server(inet_server,
	               "10.0.0.10",
	               "aa:aa:aa:aa:aa:aa",
	               "10.0.0.1",
	               nullptr,
	               true,
	               "ip src 10.0.0.15 or arp");

	L2_impl  datalink_server(inet_server);
	L2_ARP_impl arp_server(inet_server, 10, 10000);

	inet_server.inetsw(new L3_impl(inet_server, 0, 0, 0), protosw::SWPROTO_IP);
	inet_server.inetsw(new L4_TCP_impl(inet_server), protosw::SWPROTO_TCP);
	inet_server.inetsw(
		new L3_impl(inet_server, SOCK_RAW, IPPROTO_RAW,
		            protosw::PR_ATOMIC | protosw::PR_ADDR),
		protosw::SWPROTO_IP_RAW);
	inet_server.domaininit();

	/* ---- Start sniffers ---- */
	inet_client.connect(0U);
	inet_server.connect(0U);
	std::cout << "[MAIN] Sniffers started. Waiting 2 s for NIC init..." << std::endl;
	std::this_thread::sleep_for(std::chrono::seconds(2));


	/*==================================================================
	 *  SCENARIO 1 — TCP Connection Establishment (3-Way Handshake)
	 *==================================================================*/
	banner("SCENARIO 1: TCP Connection Establishment (3-Way Handshake)");

	/* Server: bind + listen */
	netlab::L5_socket_impl* listenSocket =
		new netlab::L5_socket_impl(AF_INET, SOCK_STREAM, IPPROTO_TCP, inet_server);

	sockaddr_in server_addr;
	memset(&server_addr, 0, sizeof(server_addr));
	server_addr.sin_family      = AF_INET;
	server_addr.sin_addr.s_addr = inet_server.nic()->ip_addr().s_addr;
	server_addr.sin_port        = htons(8888);

	listenSocket->bind((SOCKADDR*)&server_addr, sizeof(server_addr));
	listenSocket->listen(5);
	std::cout << "[MAIN] Server listening on port 8888" << std::endl;

	/* Client: connect (triggers SYN -> SYN+ACK -> ACK) */
	netlab::L5_socket_impl* connectSocket =
		new netlab::L5_socket_impl(AF_INET, SOCK_STREAM, IPPROTO_TCP, inet_client);

	sockaddr_in connect_addr;
	memset(&connect_addr, 0, sizeof(connect_addr));
	connect_addr.sin_family      = AF_INET;
	connect_addr.sin_addr.s_addr = inet_server.nic()->ip_addr().s_addr;
	connect_addr.sin_port        = htons(8888);

	std::cout << "[MAIN] Client calling connect()..." << std::endl;
	connectSocket->connect((SOCKADDR*)&connect_addr, sizeof(connect_addr));

	/* Server: accept the connection */
	netlab::L5_socket_impl* acceptSocket = listenSocket->accept(nullptr, nullptr);
	std::cout << "[MAIN] Connection ESTABLISHED (Scenario 1 complete)" << std::endl;
	std::this_thread::sleep_for(std::chrono::seconds(1));


	/*==================================================================
	 *  SCENARIO 2 — Data Transfer (Local IP, Client -> Server)
	 *==================================================================*/
	banner("SCENARIO 2: Data Transfer (Local IP)");

	std::string send_msg("Hello from TCP client!");
	size_t msg_size = send_msg.size();
	std::cout << "[MAIN] Client sending: \"" << send_msg
	          << "\" (" << msg_size << " bytes)" << std::endl;

	/* Send in a detached thread (non-blocking) */
	netlab::L5_socket_impl* sendSock = connectSocket;
	std::thread([sendSock, send_msg, msg_size]() {
		sendSock->send(send_msg, msg_size, 1024);
	}).detach();

	/* Server receives */
	std::string recv_buf;
	int bytes_received = acceptSocket->recv(recv_buf, msg_size, 3);
	std::cout << "[MAIN] Server received " << bytes_received
	          << " bytes: \"" << recv_buf << "\"" << std::endl;
	std::this_thread::sleep_for(std::chrono::seconds(1));


	/*==================================================================
	 *  SCENARIO 3 — Data Transfer to External IP
	 *
	 *  We create a new client socket that connects to 8.8.8.8:80.
	 *  The SYN will be routed via the default gateway (10.0.0.1).
	 *  We do NOT expect a reply (no real server) — the goal is to
	 *  demonstrate that ip_output routes through the gateway.
	 *==================================================================*/
	banner("SCENARIO 3: Data Transfer to External IP (via Gateway)");

	netlab::L5_socket_impl* extSocket =
		new netlab::L5_socket_impl(AF_INET, SOCK_STREAM, IPPROTO_TCP, inet_client);

	sockaddr_in ext_addr;
	memset(&ext_addr, 0, sizeof(ext_addr));
	ext_addr.sin_family      = AF_INET;
	ext_addr.sin_addr.s_addr = inet_addr("8.8.8.8");
	ext_addr.sin_port        = htons(80);

	std::cout << "[MAIN] Client connecting to 8.8.8.8:80 (external)..." << std::endl;
	std::cout << "[MAIN] Expected: SYN routed via gateway 10.0.0.1" << std::endl;

	/* Run connect in a thread since it will timeout (no real server) */
	std::thread ext_thread([extSocket, &ext_addr]() {
		extSocket->connect((SOCKADDR*)&ext_addr, sizeof(ext_addr));
	});

	/* Wait a few seconds to see the SYN attempts and gateway routing */
	std::this_thread::sleep_for(std::chrono::seconds(5));
	std::cout << "[MAIN] External connection attempt shown (Scenario 3 complete)" << std::endl;

	/* Detach so it doesn't block the rest of the test */
	ext_thread.detach();


	/*==================================================================
	 *  SCENARIO 4 — Large Data Transfer (TCP Segmentation)
	 *
	 *  Send > 1500 bytes to force TCP to segment the data into
	 *  multiple MSS-sized (512 byte) segments.
	 *==================================================================*/
	banner("SCENARIO 4: Large Data Transfer (TCP Segmentation, >1500 B)");

	/* Build a 4096-byte payload with a recognizable pattern */
	const size_t big_size = 4096;
	std::string big_msg;
	big_msg.reserve(big_size);
	for (size_t i = 0; i < big_size; i++)
		big_msg += static_cast<char>('A' + (i % 26));

	std::cout << "[MAIN] Client sending " << big_size
	          << " bytes (should be segmented into ~"
	          << (big_size / 512) << " segments of 512 B)" << std::endl;

	/* Send large data in a thread */
	netlab::L5_socket_impl* bigSendSock = connectSocket;
	std::thread([bigSendSock, big_msg, big_size]() {
		bigSendSock->send(big_msg, big_size, 1024);
	}).detach();

	/* Server receives all data */
	std::string big_recv;
	int total_received = acceptSocket->recv(big_recv, big_size, 10);

	std::cout << "[MAIN] Server received " << total_received << " / "
	          << big_size << " bytes" << std::endl;

	/* Verify data integrity */
	bool data_ok = (big_recv == big_msg.substr(0, total_received));
	std::cout << "[MAIN] Data integrity: "
	          << (data_ok ? "PASS" : "FAIL") << std::endl;
	if (!data_ok) {
		/* Find first mismatched byte */
		for (size_t i = 0; i < (size_t)total_received && i < big_msg.size(); i++) {
			if (big_recv[i] != big_msg[i]) {
				std::cout << "[MAIN] First mismatch at byte " << i
				          << ": got=0x" << std::hex << (int)(unsigned char)big_recv[i]
				          << " expected=0x" << (int)(unsigned char)big_msg[i]
				          << std::dec << std::endl;
				/* Show a few bytes around the mismatch */
				std::cout << "[MAIN] Got   : ";
				for (size_t j = i; j < i+20 && j < (size_t)total_received; j++)
					std::cout << big_recv[j];
				std::cout << std::endl;
				std::cout << "[MAIN] Expect: ";
				for (size_t j = i; j < i+20 && j < big_msg.size(); j++)
					std::cout << big_msg[j];
				std::cout << std::endl;
				break;
			}
		}
	}
	std::this_thread::sleep_for(std::chrono::seconds(1));


	/*==================================================================
	 *  SCENARIO 5 — Connection Teardown (FIN Handshake)
	 *==================================================================*/
	banner("SCENARIO 5: Connection Teardown (FIN Handshake)");

	std::cout << "[MAIN] Client calling shutdown(SD_SEND) — initiating FIN..." << std::endl;
	connectSocket->shutdown(SD_SEND);

	std::this_thread::sleep_for(std::chrono::seconds(2));

	std::cout << "[MAIN] Server calling shutdown(SD_RECEIVE)..." << std::endl;
	listenSocket->shutdown(SD_RECEIVE);

	std::this_thread::sleep_for(std::chrono::seconds(2));
	std::cout << "[MAIN] Connection teardown complete (Scenario 5 complete)" << std::endl;

	banner("ALL SCENARIOS COMPLETE");
	return 0;
}