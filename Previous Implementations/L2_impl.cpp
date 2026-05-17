#include <iomanip>
#include <string>

#include "../NetlabTAU/include/L3/L3.h"
#include "../NetlabTAU/include/L2/L2.h"
#include "../NetlabTAU/include/L2/L2_ARP.h"
#include "../NetlabTAU/include/L1/NIC.h"

/************************************************************************/
/*								 L2			                            */
/************************************************************************/

L2::L2(class inet_os& inet) : inet(inet) { inet.datalink(this); }

L2::~L2() { inet.datalink(nullptr); }

/************************************************************************/
/*								 L2_impl		                        */
/************************************************************************/

/*** Tip: To access the inet's src mac address, use inet.nic().mac ***/

L2_impl::L2_impl(class inet_os &inet) : L2(inet) { }

void L2_impl::ether_input(std::shared_ptr<std::vector<byte>> &m, std::vector<byte>::iterator &it, struct ether_header *eh) {
	// INSERT IMPLEMENTATION HERE
}

void L2_impl::ether_output(std::shared_ptr<std::vector<byte>> &m, std::vector<byte>::iterator &it, struct sockaddr *dst, struct L3::rtentry *rt0) 
{
	// INSERT IMPLEMENTATION HERE
}