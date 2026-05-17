#include <iostream>
#include <sstream>
#include <algorithm>
#include <iomanip>

#include "../NetlabTAU/include/L4/L4_UDP_Impl.hpp"

/*******************************************************************************************************/
/*                            L4_UDP - IMPLEMENTATION (RFC 768)                                        */
/*                                                                                                     */
/*  UDP Header (8 bytes):                                                                              */
/*    +------------------+------------------+                                                          */
/*    |  Source Port (16)|  Dest Port (16)  |                                                          */
/*    +------------------+------------------+                                                          */
/*    |  UDP Length (16) |  Checksum (16)   |                                                          */
/*    +------------------+------------------+                                                          */
/*    |            Data (if any)            |                                                          */
/*    +------------------------------------+                                                          */
/*                                                                                                     */
/*  Functions:                                                                                         */
/*    pr_input()   = recvFromL4 -- receives incoming UDP datagram from L3                              */
/*    udp_output() = sendToL4   -- builds and sends outgoing UDP datagram via L3                       */
/*******************************************************************************************************/

// This function is implemented for you. Do not change it.
int L4_UDP_Impl::pr_output(const struct pr_output_args& args) {
	return udp_output(reinterpret_cast<const struct udp_output_args*>(&args)->up);
};

/*!
 * pr_input (recvFromL4): Receives an incoming UDP datagram from L3.
 *
 * Called by L3_impl::pr_input() after IP validation, with the iterator
 * pointing at the UDP header (L3 advanced it past the IP header).
 *
 * Algorithm:
 *   1. Recover IP header (for source/dest addresses).
 *   2. Parse the 8-byte UDP header (src port, dst port, length, checksum).
 *   3. Validate checksum using the pseudo-header overlay (udpiphdr):
 *      - Save original IP bytes.
 *      - Zero the ipovly, fill: protocol=17, UDP length, src IP, dst IP.
 *      - Compute one's-complement checksum over pseudo-header + UDP.
 *      - Restore original IP bytes.
 *      - If sender checksum != 0 and computed != 0 -> bad checksum, drop.
 *        (RFC 768: checksum field == 0 means "no checksum computed".)
 *   4. Find the bound socket via in_pcblookup (ports in network byte order).
 *   5. Extract payload and deliver to socket receive buffer (so_rcv).
 *
 * @param args.m   Complete packet buffer [Eth header][IP header][UDP header][payload].
 * @param args.it  Iterator pointing at the UDP header start.
 */
void L4_UDP_Impl::pr_input(const struct pr_input_args& args)
{
	std::shared_ptr<std::vector<byte>>& m = args.m;
	std::vector<byte>::iterator& it = args.it;

	/* Recover the IP header -- it lives right after the Ethernet header */
	auto eth_end = m->begin() + sizeof(L2::ether_header);
	struct L3_impl::iphdr* ip = reinterpret_cast<struct L3_impl::iphdr*>(&(*eth_end));

	/* Parse the 8-byte UDP header at the current iterator position */
	struct L4_UDP::udphdr* uh = reinterpret_cast<struct L4_UDP::udphdr*>(&(*it));
	u_short udp_len = ntohs(uh->uh_ulen);  /* Total UDP length: header (8) + payload */

	/*
	 * --- Checksum validation using pseudo-header overlay (RFC 768) ---
	 *
	 * The UDP checksum covers a 12-byte pseudo-header + the entire UDP segment.
	 * Pseudo-header: [src IP (4)] [dst IP (4)] [zero (1)] [proto=17 (1)] [UDP len (2)]
	 *
	 * We use the udpiphdr overlay to build the pseudo-header in-place over the
	 * IP header area, compute the checksum, then restore the original IP bytes.
	 */
	struct udpiphdr* ui = reinterpret_cast<struct udpiphdr*>(&(*eth_end));
	struct udpiphdr saved_ui = *ui;  /* Save original IP header bytes */

	struct in_addr src_ip = ip->ip_src;
	struct in_addr dst_ip = ip->ip_dst;

	/* Build pseudo-header in-place: zero the overlay, set protocol/length/addresses */
	memset(&ui->ui_i, 0, sizeof(struct udpiphdr::ipovly));
	ui->ui_pr()  = IPPROTO_UDP;
	ui->ui_len() = htons(udp_len);
	ui->ui_src() = src_ip;
	ui->ui_dst() = dst_ip;

	u_short orig_sum = uh->uh_sum;

	/* Compute one's-complement sum over pseudo-header + entire UDP segment */
	int cksum_bytes = static_cast<int>(sizeof(struct udpiphdr::ipovly)) + static_cast<int>(udp_len);
	u_short computed = inet.in_cksum(reinterpret_cast<byte*>(ui), cksum_bytes);

	/* Restore the original IP header bytes (pseudo-header was built in-place) */
	*ui = saved_ui;

	/*
	 * Checksum validation:
	 *   - If orig_sum == 0: sender did not compute a checksum (RFC 768 allows this).
	 *   - If computed == 0: checksum is valid (one's-complement sum of valid data = 0).
	 *   - Otherwise: checksum mismatch -> drop the packet.
	 */
	if (orig_sum != 0 && computed != 0) {
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		std::cout << "[UDP] Bad checksum -- dropping" << std::endl;
		return;
	}

	/* Convert ports to host order for display only */
	u_short dst_port = ntohs(uh->uh_dport);
	u_short src_port = ntohs(uh->uh_sport);

	{
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		std::string s_ip(inet_ntoa(src_ip));  /* Copy to avoid static buffer overwrite */
		std::string d_ip(inet_ntoa(dst_ip));
		std::cout << "[UDP] RX " << s_ip << ":" << src_port
		          << " -> " << d_ip << ":" << dst_port
		          << "  len=" << udp_len << std::endl;
	}

	/*
	 * Find the socket bound to this destination port.
	 * in_pcblookup expects ports in NETWORK byte order (matching inp_lport from bind).
	 * The last argument (1) enables wildcard matching (INADDR_ANY).
	 */
	class inpcb_impl* inp = udb.in_pcblookup(
		src_ip, static_cast<u_int>(uh->uh_sport),
		dst_ip, static_cast<u_int>(uh->uh_dport), 1);

	if (!inp) {
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		std::cout << "[UDP] No socket for port " << dst_port << " -- dropping" << std::endl;
		return;
	}

	/* Advance iterator past the 8-byte UDP header to reach the payload */
	it += sizeof(struct L4_UDP::udphdr);
	int data_len = static_cast<int>(udp_len) - static_cast<int>(sizeof(struct L4_UDP::udphdr));

	/* Deliver payload to the socket's receive buffer and wake any waiting reader */
	socket* so = dynamic_cast<socket*>(inp->inp_socket);
	if (so && data_len > 0) {
		std::vector<byte> payload(it, it + data_len);
		so->so_rcv.sbappends(payload);
		so->sorwakeup();
	}
}

/*!
 * udp_output (sendToL4): Builds and sends a UDP datagram.
 *
 * Constructs the complete packet buffer: [Eth header][IP header][UDP header][payload]
 *
 * Algorithm:
 *   1. Read pending data from the socket send buffer (so_snd).
 *   2. Allocate a contiguous packet buffer for all layers.
 *   3. Build the UDP pseudo-header using the udpiphdr overlay:
 *      - Zero ipovly, set protocol=17, UDP length, src/dst addresses.
 *      - Fill UDP header: src port, dst port, length, checksum=0.
 *   4. Compute checksum over pseudo-header + UDP segment.
 *      RFC 768: if computed checksum is 0, transmit as 0xFFFF.
 *   5. Set ip_p = IPPROTO_UDP in the IP header slot.
 *   6. Build routing info (ro_dst = destination IP).
 *   7. Pass to ip_output via pr_output for L3 processing.
 *
 * @param up  UDP control block containing socket, ports, and addresses.
 * @return    0 on success, error code on failure.
 */
int L4_UDP_Impl::udp_output(L4_UDP::udpcb& up)
{
	socket* so = dynamic_cast<socket*>(up.inp_socket);
	if (!so)
		return EINVAL;

	/*
	 * Read pending data from socket send buffer.
	 * sbfill() takes const T& but internally writes via std::begin(data),
	 * so we use a mutable_buf wrapper to provide a non-const iterator.
	 */
	int data_len = static_cast<int>(so->so_snd.size());
	if (data_len == 0)
		return 0;

	struct mutable_buf {
		mutable std::vector<byte> v;
		auto begin() const { return v.begin(); }
		auto end()   const { return v.end(); }
		size_t size() const { return v.size(); }
	};
	mutable_buf buf;
	buf.v.resize(data_len);
	so->so_snd.sbfill(buf);

	/* Calculate sizes: UDP length = header (8) + payload */
	int udp_len  = static_cast<int>(sizeof(struct L4_UDP::udphdr)) + data_len;
	int total    = static_cast<int>(sizeof(L2::ether_header))
	             + static_cast<int>(sizeof(L3_impl::iphdr))
	             + udp_len;

	/* Allocate the full packet buffer, zero-initialized */
	std::shared_ptr<std::vector<byte>> pkt = std::make_shared<std::vector<byte>>(total, 0);

	/* Copy payload after all headers: [Eth(14)][IP(20)][UDP(8)][payload] */
	size_t payload_offset = sizeof(L2::ether_header) + sizeof(L3_impl::iphdr) + sizeof(struct L4_UDP::udphdr);
	std::copy(buf.v.begin(), buf.v.end(), pkt->begin() + payload_offset);

	/* Iterator starts at the UDP header (past Ethernet + IP headers) */
	std::vector<byte>::iterator it = pkt->begin()
	                               + sizeof(L2::ether_header)
	                               + sizeof(L3_impl::iphdr);

	/*
	 * Build the pseudo-header for checksum computation using the udpiphdr overlay.
	 * The pseudo-header occupies the same memory as the IP header area.
	 */
	struct udpiphdr* ui = reinterpret_cast<struct udpiphdr*>(
		pkt->data() + sizeof(L2::ether_header));

	/* Zero the pseudo-header overlay and fill the required fields */
	memset(&ui->ui_i, 0, sizeof(struct udpiphdr::ipovly));
	ui->ui_pr()  = IPPROTO_UDP;
	ui->ui_len() = htons(static_cast<u_short>(udp_len));
	ui->ui_src() = up.inp_laddr();  /* Local (source) IP */
	ui->ui_dst() = up.inp_faddr();  /* Foreign (destination) IP */

	/* Fill the 8-byte UDP header fields */
	ui->ui_sport() = up.inp_lport();  /* Source port (network byte order) */
	ui->ui_dport() = up.inp_fport();  /* Destination port (network byte order) */
	ui->ui_ulen()  = htons(static_cast<u_short>(udp_len));
	ui->ui_sum()   = 0;               /* Must be 0 before checksum computation */

	/* Compute one's-complement checksum over pseudo-header + UDP segment */
	int cksum_bytes = static_cast<int>(sizeof(struct udpiphdr::ipovly)) + udp_len;
	u_short ck = inet.in_cksum(reinterpret_cast<byte*>(ui), cksum_bytes);

	/* RFC 768: if computed checksum is 0, transmit as 0xFFFF to distinguish
	   from "no checksum" (a transmitted 0 means checksum was not computed) */
	ui->ui_sum() = (ck == 0) ? 0xFFFF : ck;

	{
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		std::string l_ip(inet_ntoa(up.inp_laddr()));
		std::string f_ip(inet_ntoa(up.inp_faddr()));
		std::cout << "[UDP] TX " << l_ip << ":" << ntohs(up.inp_lport())
		          << " -> " << f_ip << ":" << ntohs(up.inp_fport())
		          << "  len=" << udp_len << std::endl;
	}

	/* Set ip_p = IPPROTO_UDP (17) in the IP header so ip_output knows the protocol */
	struct L3_impl::iphdr* ip_hdr = reinterpret_cast<struct L3_impl::iphdr*>(
		pkt->data() + sizeof(L2::ether_header));
	ip_hdr->ip_p = IPPROTO_UDP;

	/* Build routing info: ro_dst contains the final IP destination for L3 routing */
	struct L3::route ro(nullptr);
	memset(&ro.ro_dst, 0, sizeof(ro.ro_dst));
	struct sockaddr_in* ro_dst = reinterpret_cast<struct sockaddr_in*>(&ro.ro_dst);
	ro_dst->sin_family = AF_INET;
	ro_dst->sin_addr   = up.inp_faddr();

	/* Hand off to L3: ip_output fills the IP header and passes to L2 */
	std::shared_ptr<std::vector<byte>> opt(nullptr);
	L3_impl::ip_output_args ip_args(pkt, it, opt, &ro, 0, nullptr);
	return inet.inetsw(protosw::SWPROTO_IP)->pr_output(ip_args);
}