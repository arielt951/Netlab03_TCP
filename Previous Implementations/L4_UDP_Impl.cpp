#include <iostream>
#include <sstream>
#include <algorithm>
#include <iomanip>

#include "../NetlabTAU/include/L4/L4_UDP_Impl.hpp"

/*******************************************************************************************************/
/*										 L4_UDP - IMPLEMENTATION									   */
/*******************************************************************************************************/

// This function is implemented for you. Do not change it.
int L4_UDP_Impl::pr_output(const struct pr_output_args& args) {
	return udp_output(reinterpret_cast<const struct udp_output_args*>(&args)->up);
};

void L4_UDP_Impl::pr_input(const struct pr_input_args& args) {
	// INSERT YOUR IMPLEMENTATION HERE
}

int L4_UDP_Impl::udp_output(L4_UDP::udpcb& up) {
	// INSERT YOUR IMPLEMENTATION HERE
	return 0;
}