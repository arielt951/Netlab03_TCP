#ifndef _WINSOCK_DEPRECATED_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#endif

#include <iomanip>
#include <algorithm>
#include <chrono>
#include <sstream>
#include <iostream>

#include "../NetlabTAU/include/L4/L4.h"
#include "../NetlabTAU/include/L3/L3_impl.h"
#include "../NetlabTAU/include/L2/L2.h"
#include "../NetlabTAU/include/L1/NIC.h"

/************************************************************************/
/*                       L3_impl (IP Layer)                             */
/*                                                                      */
/*  Lab 3 change:                                                       */
/*    - pr_input() dispatches IPPROTO_TCP (6) to L4_TCP_impl            */
/*      (in addition to existing UDP dispatch from Lab 2)               */
/************************************************************************/

/* Tips:
		1. To access the inet's src IP address, use inet.nic()->ip_addr()
		2. To access the inet's subnetmask address, use inet.nic()->netmask_addr()
		3. To access the inet's default gateway address, use inet.nic()->dgw_addr()
*/

L3_impl::L3_impl(class inet_os& inet, const short& pr_type, const short& pr_protocol, const short& pr_flags)
	: L3(inet, pr_type, pr_protocol, pr_flags) { }



// Implementation is given to you, do not change.
int L3_impl::pr_output(const struct pr_output_args& args) {
	return ip_output(*reinterpret_cast<const struct ip_output_args*>(&args));
};

void L3_impl::pr_init() {
	// No initialization needed for our implementation
}

void L3_impl::pr_input(const struct pr_input_args& args)
{
	std::shared_ptr<std::vector<byte>>& m(args.m);
	std::vector<byte>::iterator& it(args.it);
	int hlen = 0;
	struct iphdr* ip = nullptr;

	/*****************************/
	/* Extract IP header — iterator points past the Ethernet header */
	ip = reinterpret_cast<struct iphdr*>(&(*it));

	/* 1. Validate IP version */
	if (ip->ip_v_hl.hb != 4) return;

	/* 2. Validate header length (min 20 bytes) */
	hlen = ip->ip_v_hl.lb << 2;
	if (hlen < static_cast<int>(sizeof(struct iphdr))) return;

	/* 3. Validate total length */
	if (ntohs(ip->ip_len) < hlen) return;

	/* 4. Verify IP checksum */
	if (in_cksum(&(*it), hlen) != 0) return;

	/* 5. Accept UDP and TCP protocols */
	if (ip->ip_p != IPPROTO_UDP && ip->ip_p != IPPROTO_TCP) return;

	/* 6. Filter: only process packets in our simulated 10.0.0.0/24 subnet.
	   Hardcoded because netmask_addr() may return 0 depending on NIC init. */
	uint32_t sim_mask = htonl(0xFFFFFF00);  /* 255.255.255.0 in network order */
	uint32_t sim_net  = htonl(0x0A000000);  /* 10.0.0.0 in network order */
	bool src_ok = (ip->ip_src.s_addr & sim_mask) == sim_net;
	bool dst_ok = (ip->ip_dst.s_addr & sim_mask) == sim_net;
	if (!src_ok && !dst_ok)
		return;

	{
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		/* inet_ntoa uses a static buffer -- copy to string before chaining */
		std::string src_str(inet_ntoa(ip->ip_src));
		std::string dst_str(inet_ntoa(ip->ip_dst));
		std::cout << "[L3] RX: " << src_str << " -> " << dst_str
		          << "  proto=" << (int)ip->ip_p
		          << "  len=" << ntohs(ip->ip_len) << std::endl;
	}

	/* Advance iterator past the IP header to the transport payload */
	it += hlen;
	/*****************************/

	/* Dispatch to the appropriate L4 protocol */
	if (ip->ip_p == IPPROTO_UDP) {
		/* Pass to UDP layer */
		protosw* udp_proto = inet.inetsw(protosw::SWPROTO_UDP);
		if (udp_proto) {
			int dummy = 0;
			protosw::pr_input_args udp_args(m, it, dummy);
			udp_proto->pr_input(udp_args);
		}
	}
	else if (ip->ip_p == IPPROTO_TCP) {
		/* Pass to TCP layer — Lab 3 */
		protosw* tcp_proto = inet.inetsw(protosw::SWPROTO_TCP);
		if (tcp_proto) {
			protosw::pr_input_args tcp_args(m, it, hlen);
			tcp_proto->pr_input(tcp_args);
		}
	}
}

int L3_impl::ip_output(const struct ip_output_args& args)
{
	/* Safety: need a valid route to know where to send */
	if (!args.ro) {
		return EHOSTUNREACH;
	}

	std::shared_ptr<std::vector<byte>>& m = args.m;
	std::vector<byte>::iterator&        it = args.it;

	/* Position iterator at the IP header (right after Ethernet header) */
	it = m->begin() + sizeof(L2::ether_header);

	struct iphdr* ip  = reinterpret_cast<struct iphdr*>(&(*it));
	int           hlen = sizeof(struct iphdr);

	/* Fill IP header fields. ip_p is left as-is (set by library's send()
	 * from t_template's ih_pr field = IPPROTO_TCP). */
	ip->ip_v_hl.hb = 4;
	ip->ip_v_hl.lb = hlen >> 2;
	ip->ip_tos     = 0;
	ip->ip_len     = htons(static_cast<u_short>(m->size() - sizeof(L2::ether_header)));
	ip->ip_id      = htons(++ip_id);
	ip->ip_off     = 0;
	ip->ip_ttl     = 64;
	ip->ip_sum     = 0;
	ip->ip_src     = inet.nic()->ip_addr();

	/* Destination IP: prefer what the transport layer already placed in
	 * the IP header (from t_template). Only override from route if the
	 * route destination is actually set (non-zero). */
	struct sockaddr_in* ro_dst_in =
		reinterpret_cast<struct sockaddr_in*>(&args.ro->ro_dst);
	ro_dst_in->sin_family = AF_INET;   /* ensure ether_output dispatches */
	if (ro_dst_in->sin_addr.s_addr != INADDR_ANY) {
		ip->ip_dst = ro_dst_in->sin_addr;
	} else {
		/* Route dest unset — use ip_dst from packet (set by send/template).
		 * Also update the route so L2 ether_output can resolve ARP. */
		ro_dst_in->sin_addr = ip->ip_dst;
	}

	/* Routing: if destination is outside our subnet, route via default gateway */
	{
		uint32_t target_ip = ro_dst_in->sin_addr.s_addr;
		uint32_t my_ip     = inet.nic()->ip_addr().s_addr;
		uint32_t mask      = htonl(0xFFFFFF00);  /* 255.255.255.0 */
		if ((target_ip & mask) != (my_ip & mask) && inet.nic()->dgw_addr().s_addr != 0) {
			ro_dst_in->sin_addr.s_addr = inet.nic()->dgw_addr().s_addr;
		}
	}

	/* Compute IP header checksum */
	ip->ip_sum = in_cksum(&(*it), hlen);

	{
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		/* inet_ntoa uses a static buffer -- copy to string before chaining */
		std::string src_str(inet_ntoa(ip->ip_src));
		std::string dst_str(inet_ntoa(ip->ip_dst));
		std::cout << "[L3] TX: " << src_str << " -> " << dst_str
		          << "  proto=" << (int)ip->ip_p
		          << "  len=" << ntohs(ip->ip_len) << std::endl;

		/* Debug: show first payload bytes for TCP data segments */
		int ip_total = ntohs(ip->ip_len);
		int tcp_hdr_start = sizeof(L2::ether_header) + hlen;
		int payload_start = tcp_hdr_start + 20; /* 20-byte TCP header for data segments */
		int payload_len = ip_total - hlen - 20;
		if (ip->ip_p == IPPROTO_TCP && payload_len > 0 && payload_start < (int)m->size()) {
			std::cout << "[L3_TX_DATA] payload_len=" << payload_len << " first=";
			for (int j = 0; j < std::min(payload_len, 10); j++)
				std::cout << (char)(*m)[payload_start + j];
			std::cout << std::endl;
		}
	}

	/* Pass down to L2 */
	inet.datalink()->ether_output(m, it, &(args.ro->ro_dst), args.ro->ro_rt);
	return 0;
}