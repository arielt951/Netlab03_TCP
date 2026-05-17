#include <list>
#include <iomanip>

#include "../NetlabTAU/include/L3/L3_impl.h"
#include "../NetlabTAU/include/L2/L2.h"
#include "../NetlabTAU/include/L2/L2_ARP_impl.h"

#include <algorithm>

/**********************************************************************************************************/
/*											L2_ARP_impl::ArpCache										  */
/**********************************************************************************************************/

L2_ARP_impl::ArpCache::ArpCache(const unsigned long arp_maxtries, const unsigned int arpt_down)
	: arp_maxtries(arp_maxtries), arpt_down(arpt_down) { }

void L2_ARP_impl::ArpCache::cleanup()
{
	u_long oldest;
	unsigned long long oldestTime(0);
	for (auto it = begin(); it != end();) {
		if (!it->second->valid())
			erase(it);
		else if (oldestTime < it->second->getLaTimeStamp()) {
			oldest = it->first;
			oldestTime = (it)->second->getLaTimeStamp();
		}
		it++;
	}

	if (size() == arp_maxtries)
		erase(find(oldest));
	else if (size() > arp_maxtries)
		throw std::runtime_error("ArpCache:: Too Many elements inserted to ARP Cache!");
}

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
/*											L2_ARP_impl													  */
/**********************************************************************************************************/

// Constructor
L2_ARP_impl::L2_ARP_impl(inet_os& inet, const unsigned long arp_maxtries, const int arpt_down)
	: L2_ARP(inet, arp_maxtries, arpt_down), arpcache(ArpCache(arp_maxtries, arpt_down)) { }

// This function implemented for you.

	/*
		insertPermanent Function The insertPermanent function is called by the ARP input routine when a packet is received.
		 * ip - The ip.
		 * la_mac - The la mac.
	*/
void L2_ARP_impl::insertPermanent(const u_long ip, const mac_addr& la_mac) {
	arpcache[ip] = std::shared_ptr<L2_ARP::llinfo_arp>(new L2_ARP::llinfo_arp(la_mac, true));
}

// This function implemented for you.

	/*
		arpwhohas Function The arpwhohas function is normally called by arpresolve to broadcast an ARP request.
			* addr - The IP address.
	*/
void L2_ARP_impl::arpwhohas(const struct in_addr& addr) { return arprequest(addr.s_addr); }

/************************************************************************/
/*							 Your Solution						        */
/************************************************************************/

/*
	arprequest Function The arprequest function is called by arpresolve to send an ARP request.
		* tip - The target IP.
*/
void L2_ARP_impl::arprequest(const u_long& tip)
{
	// INSERT YOUR IMPLEMENTATION HERE
}

/*
	arpresolve Function The arpresolve function is called by the datalink layer to resolve an IP address into a MAC address.
		* m - The std::shared_ptr<std::vector<byte>> to process.
		* it - The iterator to m.
		* mflags - The flags.
		* dst - The destination.
*/
L2_ARP_impl::mac_addr* L2_ARP_impl::arpresolve(std::shared_ptr<std::vector<byte>>& m, std::vector<byte>::iterator& it, short m_flags, struct sockaddr* dst)
{
	// INSERT YOUR IMPLEMENTATION HERE
	return nullptr;
}

/*
	arplookup Function The arplookup function is called by arpresolve to lookup an ARP entry.
		* addr - The IP address.
		* create - The create flag.
*/
std::shared_ptr<L2_ARP::llinfo_arp> L2_ARP_impl::arplookup(const u_long addr, bool create)
{
	// INSERT YOUR IMPLEMENTATION HERE
	return nullptr;
}

/*
	in_arpinput Function The in_arpinput function is called by the ARP input routine when a packet is received.
		* m - The std::shared_ptr<std::vector<byte>> to process.
		* it - The iterator to m.
*/
void L2_ARP_impl::in_arpinput(std::shared_ptr<std::vector<byte>>& m, std::vector<byte>::iterator& it) {
	// INSERT YOUR IMPLEMENTATION HERE
}

/*
	SendArpReply Function The SendArpReply function is called by arpresolve to send an ARP reply.
		* itaddr - The itaddr.
		* isaddr - The isaddr.
		* hw_tgt - The hw tgt.
		* hw_snd - The hw snd.
*/
void L2_ARP_impl::SendArpReply(const struct in_addr& itaddr, const struct in_addr& isaddr, const mac_addr& hw_tgt, const mac_addr& hw_snd) const
{
	// INSERT YOUR IMPLEMENTATION HERE
}