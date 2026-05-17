#ifndef _WINSOCK_DEPRECATED_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#endif

#include <iomanip>
#include <algorithm>

#include "../NetlabTAU/include/L4/L4.h"
#include "../NetlabTAU/include/L3/L3_impl.h"
#include "../NetlabTAU/include/L2/L2.h"
#include "../NetlabTAU/include/L1/NIC.h"

/************************************************************************/
/*                         L3_impl				                        */
/************************************************************************/

/* Tips: 
		1. To access the inet's src IP address, use inet.nic().ip_addr
		2. To access the inet's subnetmask address, use inet.nic()._netmask_addr
		3. To access the inet's default gateway address, use inet.nic()._dgw_addr
*/

L3_impl::L3_impl(class inet_os &inet, const short &pr_type, const short &pr_protocol, const short &pr_flags)
	: L3(inet, pr_type, pr_protocol, pr_flags) { }

// Implementation is given to you, do not change - implement ip_output yourself.
int L3_impl::pr_output(const struct pr_output_args& args) { return ip_output(*reinterpret_cast<const struct ip_output_args*>(&args)); };

void L3_impl::pr_init() {
	// INSERT IMPLEMENTATION HERE
}

void L3_impl::pr_input(const struct pr_input_args &args) {

	std::shared_ptr<std::vector<byte>>& m(args.m); // The packet - a vector of bytes.
	std::vector<byte>::iterator& it(args.it); // Iterator to the current position in the packet.
	int hlen = 0; // The header length - calculate it.
    struct iphdr* ip = nullptr; // The IP header - cast the iterator to this type.

	// INSERT IMPLEMENTATION BELOW
	/*****************************/
	
	

	
	
	/*****************************/
	// INSERT IMPLEMENTATION ABOVE

	// Connect to L4 - UDP's input function.

	// INSERT IMPLEMENTATION BELOW
	/*****************************/





	/*****************************/
	// INSERT IMPLEMENTATION ABOVE
}

int L3_impl::ip_output(const struct ip_output_args &args) {
	// INSERT IMPLEMENTATION HERE
	return 0;
}