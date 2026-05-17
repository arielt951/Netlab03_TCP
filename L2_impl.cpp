#include <iomanip>
#include <string>

#include "../NetlabTAU/include/L3/L3.h"
#include "../NetlabTAU/include/L2/L2.h"
#include "../NetlabTAU/include/L2/L2_ARP.h"
#include "../NetlabTAU/include/L1/NIC.h"

/************************************************************************/
/*                       L2 (Ethernet Layer)                            */
/*                                                                      */
/*  Changes from Lab 1:                                                 */
/*    - ether_output uses arpresolve() to get destination MAC           */
/*    - ether_input handles EtherType 0x0806 (ARP dispatch)             */
/************************************************************************/

L2::L2(class inet_os& inet) : inet(inet) { inet.datalink(this); }

L2::~L2() { inet.datalink(nullptr); }

/************************************************************************/
/*							 L2_impl		                        */
/************************************************************************/

/*** Tip: To access the inet's src mac address, use inet.nic().mac ***/

L2_impl::L2_impl(class inet_os& inet) : L2(inet) { }

void L2_impl::ether_input(std::shared_ptr<std::vector<byte>>& m, std::vector<byte>::iterator& it, struct ether_header* eh)
{
	u_short ether_type = eh->ether_type;

	/* DEBUG: trace every frame entering ether_input */
	{
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		std::cout << "[L2] ether_input: type=0x" << std::hex << ntohs(ether_type)
		          << std::dec << " size=" << m->size() << std::endl;
	}

	/* Drop frames that originated from our own MAC (pcap reflection) */
	if (eh->ether_shost == inet.nic()->mac())
		return;

	switch (ether_type) {
	case L2::ether_header::ETHERTYPE_IP:
	{
		/* Pass to L3 (IP layer) */
		protosw* ip_proto = inet.inetsw(protosw::SWPROTO_IP);
		if (ip_proto) {
			int iphlen = 0;
			protosw::pr_input_args args(m, it, iphlen);
			ip_proto->pr_input(args);
		}
		break;
	}
	case L2::ether_header::ETHERTYPE_ARP:   /* 0x0806 -- NEW in Lab 2 */
	{
		/* Pass to ARP module */
		if (inet.arp())
			inet.arp()->in_arpinput(m, it);
		break;
	}
	default:
		/* Unknown type — drop silently */
		break;
	}
}

void L2_impl::ether_output(std::shared_ptr<std::vector<byte>>& m, std::vector<byte>::iterator& it, struct sockaddr* dst, struct L3::rtentry* rt0)
{
	L2::ether_header* eh;
	mac_addr desten;
	u_short ether_type = 0;

	/* ABSOLUTE FIRST PRINT - proves ether_output was entered */
	printf("[L2] ether_output ENTER: sa_family=%d\n", dst ? (int)dst->sa_family : -1);
	fflush(stdout);

	if (dst->sa_family == AF_INET) {
		/* IP packet — resolve MAC via ARP */
		printf("[L2] ether_output: AF_INET, arp=%p\n", (void*)inet.arp());
		if (inet.arp() == nullptr)
			return;

		/* Lab 2 change: resolve MAC via ARP (arpresolve) instead of hardcoded lookup */
		mac_addr* resolved = inet.arp()->arpresolve(m, it, 0, dst);
		printf("[L2] arpresolve returned: %p\n", (void*)resolved);
		if (resolved == nullptr)
			return;   /* ARP is holding the packet */

		desten = *resolved;
		ether_type = htons(L2::ether_header::ETHERTYPE_IP);
	}
	else if (dst->sa_family == AF_UNSPEC) {
		/* Pre-filled Ethernet header (used by ARP itself) */
		printf("[L2] ether_output: AF_UNSPEC (ARP frame)\n");
		eh = reinterpret_cast<L2::ether_header*>(dst->sa_data);
		desten    = eh->ether_dhost;
		ether_type = eh->ether_type;
	}
	else {
		return;  /* Unsupported address family */
	}

	/* Write Ethernet header */
	it = m->begin();
	eh = reinterpret_cast<L2::ether_header*>(&(*it));
	eh->ether_dhost = desten;
	eh->ether_shost = inet.nic()->mac();
	eh->ether_type  = ether_type;

	/* Pad to minimum Ethernet frame size (60 bytes data, 14 header = 74? No: ETHERMIN=46 bytes data) */
	size_t data_len = m->size() - sizeof(L2::ether_header);
	if (data_len < ETHERMIN) {
		m->resize(sizeof(L2::ether_header) + ETHERMIN, 0);
		it = m->begin();
	}

	/* Transmit via NIC */
	printf("[L2] ether_output TX: size=%zu type=0x%04x\n", m->size(), ntohs(ether_type));
	inet.nic()->lestart(m, it);
}