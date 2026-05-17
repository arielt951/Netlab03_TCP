#include <list>
#include <iomanip>

#include "../NetlabTAU/include/L3/L3.h"
#include "../NetlabTAU/include/L2/L2.h"
#include "../NetlabTAU/include/L2/L2_ARP_impl.h"

#include <algorithm>

/**********************************************************************************************************/
/*                            L2_ARP_impl::ArpCache                                                       */
/*  A bounded ARP cache (extends std::map<IP, llinfo_arp>).                                               */
/*  Enforces a maximum of arp_maxtries entries. When full, cleanup() evicts the oldest entry               */
/*  (smallest timestamp). Expired entries (valid() == false) are also pruned during cleanup.               */
/**********************************************************************************************************/

L2_ARP_impl::ArpCache::ArpCache(const unsigned long arp_maxtries, const unsigned int arpt_down)
	: arp_maxtries(arp_maxtries), arpt_down(arpt_down) { }

/*!
 * cleanup: Evicts entries from the ARP cache to make room for new ones.
 * 
 * Algorithm:
 *   1. Remove any entries whose valid() returns false (expired by time).
 *   2. If the cache is still at capacity (size == arp_maxtries), evict the
 *      entry with the smallest (oldest) la_timeStamp.
 *   3. If size > arp_maxtries, something went wrong -- throw.
 *
 * ARP Cache Rules (from class slides):
 *   - Valid entries expire after MAX_TIME_STAMP (100 seconds)
 *   - Incomplete entries expire after 3 seconds
 *   - Rate limit: max 1 ARP request per second
 *   - After 5 failures: 20-second backoff (arpt_down)
 */
void L2_ARP_impl::ArpCache::cleanup()
{
	if (empty()) return;

	/* Initialize 'oldest' to the first entry to avoid uninitialized access */
	u_long oldest = begin()->first;
	unsigned long long oldestTime = begin()->second->getLaTimeStamp();

	for (auto it = begin(); it != end(); ) {
		/* Remove expired entries (valid() checks against MAX_TIME_STAMP) */
		if (!it->second->valid()) {
			it = erase(it);   /* erase() returns the next valid iterator */
			continue;
		}
		/* Track the entry with the smallest (oldest) timestamp for eviction */
		if (it->second->getLaTimeStamp() < oldestTime) {
			oldest     = it->first;
			oldestTime = it->second->getLaTimeStamp();
		}
		++it;
	}

	/* If cache is exactly full, evict the oldest entry to make room */
	if (size() == arp_maxtries)
		erase(find(oldest));
	else if (size() > arp_maxtries)
		throw std::runtime_error("ArpCache:: Too Many elements inserted to ARP Cache!");
}

/* operator[]: Ensures cache does not exceed arp_maxtries before inserting a new key. */
L2_ARP_impl::ArpCache::mapped_type& L2_ARP_impl::ArpCache::operator[] (const key_type& k) {
	if (size() >= arp_maxtries)
		cleanup();
	return _Myt::operator[](k);
}

L2_ARP_impl::ArpCache::mapped_type& L2_ARP_impl::ArpCache::operator[] (key_type&& k) {
	if (size() >= arp_maxtries)
		cleanup();
	return _Myt::operator[](k);
}

/*!
 * find: Looks up an IP in the cache. If the entry exists but is expired
 *       (valid() == false), it is erased and end() is returned.
 */
L2_ARP_impl::ArpCache::iterator L2_ARP_impl::ArpCache::find(const key_type& _Keyval) {
	iterator it(_Myt::find(_Keyval));
	if (it != end())
		if (it->second->valid())
			return it;
		else
			erase(it);
	return end();
}

/**********************************************************************************************************/
/*                            L2_ARP_impl                                                                 */
/*  ARP protocol implementation (RFC 826).                                                                */
/*  Provides: arprequest, arpresolve, arplookup, in_arpinput, SendArpReply.                               */
/**********************************************************************************************************/

/*
 * Workaround: arp_maxtries and arpt_down are private in the base class L2_ARP,
 * and the header L2_ARP_impl.h is read-only (framework-provided). We store the
 * constructor parameters in a static map keyed by 'this' so arpresolve() can
 * pass them to clearToSend().
 */
static std::map<L2_ARP_impl*, std::pair<unsigned long, unsigned int>> s_arp_params;

L2_ARP_impl::L2_ARP_impl(inet_os& inet, const unsigned long arp_maxtries, const int arpt_down)
	: L2_ARP(inet, arp_maxtries, arpt_down), arpcache(ArpCache(arp_maxtries, arpt_down))
{
	s_arp_params[this] = { arp_maxtries, static_cast<unsigned int>(arpt_down) };
}

// This function implemented for you.
void L2_ARP_impl::insertPermanent(const u_long ip, const mac_addr& la_mac) {
	arpcache[ip] = std::shared_ptr<L2_ARP::llinfo_arp>(new L2_ARP::llinfo_arp(la_mac, true));
}

// This function implemented for you.
void L2_ARP_impl::arpwhohas(const struct in_addr& addr) { return arprequest(addr.s_addr); }

/************************************************************************/
/*                       ARP Implementation                             */
/************************************************************************/

/*!
 * arprequest: Broadcasts an ARP REQUEST on the network.
 *
 * Builds a 28-byte ARP packet (RFC 826):
 *   - Hardware type: 1 (Ethernet)
 *   - Protocol type: 0x0800 (IP)
 *   - Operation: 1 (REQUEST)
 *   - Sender MAC/IP: our own address
 *   - Target MAC: 00:00:00:00:00:00 (unknown)
 *   - Target IP: the address we want to resolve
 *
 * The Ethernet frame is broadcast (FF:FF:FF:FF:FF:FF) with EtherType 0x0806.
 * We use AF_UNSPEC + pre-filled ether_header in sockaddr to bypass arpresolve
 * (which would cause infinite recursion for ARP-over-ARP).
 *
 * @param tip  Target IP address to resolve (network byte order).
 */
void L2_ARP_impl::arprequest(const u_long& tip)
{
	/* Our source IP and MAC from the NIC */
	u_long sip = inet.nic()->ip_addr().s_addr;
	mac_addr smac = inet.nic()->mac();

	/* Broadcast destination MAC: FF:FF:FF:FF:FF:FF */
	mac_addr broadcast_mac;
	memset(&broadcast_mac, 0xFF, sizeof(mac_addr));

	/* Build the 28-byte ARP REQUEST payload using the framework helper */
	std::vector<byte>::iterator arp_it;
	std::shared_ptr<std::vector<byte>> m =
		L2_ARP::ether_arp::make_arp_request(tip, sip, broadcast_mac, smac, arp_it);

	/*
	 * Build a sockaddr with AF_UNSPEC and a pre-filled Ethernet header.
	 * AF_UNSPEC tells ether_output to use the header as-is (no arpresolve call).
	 * This is how ARP packets avoid infinite recursion.
	 */
	struct sockaddr dst;
	dst.sa_family = AF_UNSPEC;
	struct L2::ether_header* eh = reinterpret_cast<struct L2::ether_header*>(dst.sa_data);
	eh->ether_dhost = broadcast_mac;
	eh->ether_shost = smac;
	eh->ether_type  = htons(L2::ether_header::ETHERTYPE_ARP);

	{
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		struct in_addr tip_addr;
		tip_addr.s_addr = tip;
		std::string tip_str(inet_ntoa(tip_addr));
		std::string sip_str(inet_ntoa(inet.nic()->ip_addr()));
		std::cout << "[ARP] REQUEST: Who has " << tip_str
		          << "? Tell " << sip_str << std::endl;
	}

	/* Send the frame via L2 ether_output -> NIC -> wire */
	inet.datalink()->ether_output(m, arp_it, &dst, nullptr);
}

/*!
 * arpresolve: Called by ether_output() to resolve a destination IP to a MAC address.
 *
 * Cache HIT:  Returns a pointer to the cached MAC address immediately.
 * Cache MISS: Queues the outgoing packet in la_hold (RFC 1122: at most one packet),
 *             sends an ARP REQUEST (rate-limited by clearToSend), and returns nullptr.
 *             The caller (ether_output) must not send the packet until resolution completes.
 *
 * Rate limiting (from class slides):
 *   - clearToSend() allows max 1 request per second
 *   - After arp_maxtries (5) failures, backs off for arpt_down (20 seconds)
 *
 * @param m        Packet buffer to be sent (held in la_hold on cache miss).
 * @param it       Iterator into the packet buffer.
 * @param m_flags  Packet flags (unused in our implementation).
 * @param dst      Destination sockaddr (cast to sockaddr_in for the target IP).
 * @return         Pointer to cached MAC on hit, nullptr on miss (packet is queued).
 */
L2_ARP_impl::mac_addr* L2_ARP_impl::arpresolve(
	std::shared_ptr<std::vector<byte>>& m, std::vector<byte>::iterator& it,
	short m_flags, struct sockaddr* dst)
{
	struct sockaddr_in* sin = reinterpret_cast<struct sockaddr_in*>(dst);
	u_long target_ip = sin->sin_addr.s_addr;

	/* Look up or create an ARP entry for this IP */
	std::shared_ptr<L2_ARP::llinfo_arp> la = arplookup(target_ip, true);
	if (!la)
		return nullptr;

	/* Cache HIT: the entry has a non-zero MAC address -> return it */
	mac_addr zero_mac;
	memset(&zero_mac, 0, sizeof(mac_addr));
	if (!(la->getLaMac() == zero_mac))
		return &la->getLaMac();

	/*
	 * Cache MISS: MAC is all zeros (unresolved).
	 *   1. Queue the outgoing packet in la_hold (replaces any previous held packet).
	 *   2. If clearToSend allows, broadcast an ARP REQUEST.
	 *   3. Return nullptr -- caller must not send the packet yet.
	 */
	la->push(m, it);

	struct in_addr addr;
	addr.s_addr = target_ip;
	auto& params = s_arp_params[this];
	if (la->clearToSend(params.first, params.second))
		arpwhohas(addr);

	return nullptr;
}

/*!
 * arplookup: Searches the ARP cache for an entry matching the given IP.
 *
 * @param addr    IP address to look up (network byte order).
 * @param create  If true, creates a new empty entry on cache miss.
 * @return        Shared pointer to the llinfo_arp entry, or nullptr if not found
 *                and create == false.
 */
std::shared_ptr<L2_ARP::llinfo_arp> L2_ARP_impl::arplookup(const u_long addr, bool create)
{
	auto it = arpcache.find(addr);
	if (it != arpcache.end())
		return it->second;

	if (!create)
		return nullptr;

	arpcache[addr] = std::make_shared<L2_ARP::llinfo_arp>();
	return arpcache[addr];
}

/*!
 * in_arpinput: Processes an incoming ARP packet (RFC 826 algorithm).
 *
 * Implements the RFC 826 receive algorithm with the critical requirement:
 *   "The <sender IP, sender MAC> pair is merged into the table BEFORE
 *    the opcode is looked at."
 *
 * Algorithm:
 *   1. Extract sender MAC (arp_sha), sender IP (arp_spa), target IP (arp_tpa).
 *   2. MERGE FIRST: If sender IP already exists in our cache:
 *      a. Update its MAC with the sender's hardware address.
 *      b. If a packet is held (la_hold), release it via ether_output.
 *      c. Set merge_flag = true.
 *   3. If target IP != our IP, drop the packet (not addressed to us).
 *   4. If merge_flag == false, create a new cache entry for the sender.
 *   5. NOW check opcode:
 *      a. ARPOP_REQUEST (1): Send an ARP REPLY with our MAC address.
 *      b. ARPOP_REPLY (2): Log the resolution (cache was already updated in step 2).
 *
 * @param m   Received ARP frame (includes Ethernet header).
 * @param it  Iterator pointing to the ARP payload (past the Ethernet header).
 */
void L2_ARP_impl::in_arpinput(std::shared_ptr<std::vector<byte>>& m, std::vector<byte>::iterator& it)
{
	struct L2_ARP::ether_arp* ea = reinterpret_cast<struct L2_ARP::ether_arp*>(&(*it));

	/* Extract sender and target addresses from the ARP payload */
	mac_addr sender_mac = ea->arp_sha;
	struct in_addr isaddr;   /* sender IP */
	struct in_addr itaddr;   /* target IP */
	memcpy(&isaddr.s_addr, ea->arp_spa, 4);
	memcpy(&itaddr.s_addr, ea->arp_tpa, 4);

	/*
	 * RFC 826 Step 1: MERGE before checking opcode.
	 * If the sender IP is already in our cache, update its MAC address.
	 * This ensures we always have the latest MAC for known hosts.
	 */
	bool merge_flag = false;
	std::shared_ptr<L2_ARP::llinfo_arp> la = arplookup(isaddr.s_addr, false);
	if (la) {
		la->update(sender_mac);
		merge_flag = true;

		/* If we were holding a packet for this IP, release it now */
		if (!la->empty()) {
			struct sockaddr_in held_dst;
			memset(&held_dst, 0, sizeof(held_dst));
			held_dst.sin_family = AF_INET;
			held_dst.sin_addr   = isaddr;

			{
				std::lock_guard<std::mutex> lock(inet.print_mutex);
				std::cout << "[ARP] Resolved " << inet_ntoa(isaddr)
				          << " -- sending held packet" << std::endl;
			}

			std::shared_ptr<std::vector<byte>> held_m = la->front();
			std::vector<byte>::iterator held_it = la->front_it();
			inet.datalink()->ether_output(held_m, held_it,
			                              reinterpret_cast<struct sockaddr*>(&held_dst), nullptr);
			la->pop();
		}
	}

	/* Drop if this ARP packet is not addressed to our IP */
	if (itaddr.s_addr != inet.nic()->ip_addr().s_addr)
		return;

	/* If the sender was NOT already in our cache, add them now */
	if (!merge_flag) {
		la = arplookup(isaddr.s_addr, true);
		if (la)
			la->update(sender_mac);
	}

	/* RFC 826 Step 2: NOW check the opcode (after merge) */
	u_short op = ntohs(ea->ea_hdr.ar_op);

	if (op == L2_ARP::ether_arp::arphdr::ARPOP_REQUEST) {
		/* ARP REQUEST for our IP -- reply with our MAC address */
		struct in_addr myaddr = inet.nic()->ip_addr();
		mac_addr mymac = inet.nic()->mac();

		{
			std::lock_guard<std::mutex> lock(inet.print_mutex);
			std::string sender_str(inet_ntoa(isaddr));
			std::string target_str(inet_ntoa(itaddr));
			std::cout << "[ARP] REQUEST from " << sender_str
			          << " for " << target_str << " -- sending REPLY" << std::endl;
		}

		SendArpReply(isaddr, myaddr, sender_mac, mymac);
	}
	else {
		/* ARP REPLY -- cache was already updated in the merge step above */
		std::lock_guard<std::mutex> lock(inet.print_mutex);
		std::cout << "[ARP] REPLY: " << inet_ntoa(isaddr)
		          << " is at " << sender_mac << std::endl;
	}
}

/*!
 * SendArpReply: Builds and unicasts an ARP REPLY frame.
 *
 * ARP REPLY packet (28 bytes):
 *   - Operation: 2 (REPLY)
 *   - Sender MAC/IP: our address (we are answering the request)
 *   - Target MAC/IP: the original requester's address
 *
 * The Ethernet frame is unicast to the requester's MAC (not broadcast).
 *
 * @param itaddr  Original requester's IP (becomes target in the reply).
 * @param isaddr  Our IP (becomes sender in the reply).
 * @param hw_tgt  Original requester's MAC (Ethernet destination).
 * @param hw_snd  Our MAC (Ethernet source).
 */
void L2_ARP_impl::SendArpReply(const struct in_addr& itaddr, const struct in_addr& isaddr,
                                const mac_addr& hw_tgt, const mac_addr& hw_snd) const
{
	std::vector<byte>::iterator arp_it;
	std::shared_ptr<std::vector<byte>> m =
		L2_ARP::ether_arp::make_arp_reply(itaddr.s_addr, isaddr.s_addr, hw_tgt, hw_snd, arp_it);

	/* Use AF_UNSPEC with pre-filled Ethernet header (unicast to requester) */
	struct sockaddr dst;
	dst.sa_family = AF_UNSPEC;
	struct L2::ether_header* eh = reinterpret_cast<struct L2::ether_header*>(dst.sa_data);
	eh->ether_dhost = hw_tgt;
	eh->ether_shost = hw_snd;
	eh->ether_type  = htons(L2::ether_header::ETHERTYPE_ARP);

	inet.datalink()->ether_output(m, arp_it, &dst, nullptr);
}