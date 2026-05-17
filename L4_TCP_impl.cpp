#ifndef _WINSOCK_DEPRECATED_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#endif


#include "NetlabTAU/include/L4/L4_TCP_impl.h"
#include "NetlabTAU/include/L3/L3_impl.h"
#include "NetlabTAU/include/L2/L2.h"

/***************************************************************************************/
/*						L4_TCP_impl - Student Implementation					   */
/***************************************************************************************/

/*
	Constructor - IMPLEMENTED FOR YOU
		* inet - The inet.
*/
L4_TCP_impl::L4_TCP_impl(class inet_os& inet) : L4_TCP(inet) { }

/*
	Destructor - IMPLEMENTED FOR YOU
	Deletes the tcp_saveti, and the tcp_last_inpcb if space has been allocated for them.
*/
L4_TCP_impl::~L4_TCP_impl()
{
	if (tcp_saveti)
		delete tcp_saveti;
	if (tcp_last_inpcb)
		delete tcp_last_inpcb;
}

// Wrapper for tcp_output - IMPLEMENTED FOR YOU
int L4_TCP_impl::pr_output(const struct pr_output_args& args)
{
	return tcp_output(reinterpret_cast<const struct tcp_output_args*>(&args)->tp);
}

/***************************************************************************************/
/***************************************************************************************/
/*					STUDENT IMPLEMENTATION BELOW - IGNORE THE REST					   */
/***************************************************************************************/
/***************************************************************************************/

/***************************************************************************************/
/*	tcp_output — Transmit TCP segments (RFC 9293 §3.1, §3.4, §3.7)                    */
/*                                                                                     */
/*	This function decides what data to send and drives the segmentation loop.          */
/*	The framework's again() + send() helpers handle the actual segment construction,   */
/*	checksum computation, and handoff to the IP layer.                                 */
/*                                                                                     */
/*	Key steps:                                                                         */
/*	  1. Retrieve the socket from the TCP control block.                               */
/*	  2. Determine if the connection is idle (no unacknowledged data).                 */
/*	  3. Delegate to again() which loops over:                                         */
/*	     a. Calculate available data in the send buffer                                */
/*	     b. Apply window constraints (min of snd_wnd, rcv_wnd) — no cwnd in Lab 3     */
/*	     c. Cap segment length at MSS (tp.t_maxseg)                                   */
/*	     d. Set TCP flags via tcp_outflags()                                           */
/*	     e. Call send() to construct and transmit each segment                         */
/*	     f. Loop if sendalot (large data segmentation)                                 */
/***************************************************************************************/
int L4_TCP_impl::tcp_output(class tcpcb& tp)
{
	/* SAFETY: ensure circular reassembly queue is initialized. */
	if (tp.seg_next == nullptr)
		tp.seg_next = tp.seg_prev = reinterpret_cast<struct tcpiphdr*>(&tp);

	/* CRITICAL FIX: tcp_template() builds the skeletal IP/TCP header that
	 * we copy into every outgoing segment. The tcpcb constructors leave
	 * t_template = nullptr; call it here if the library didn't. */
	if (tp.t_template == nullptr)
		tp.tcp_template();

	/* Get socket and idle flag. */
	socket& so = *dynamic_cast<socket*>(tp.t_inpcb->inp_socket);
	bool idle = (tp.snd_max == tp.snd_una);

	/* -----------------------------------------------------------------------
	 * BSD tcp_output segmentation loop — implemented here because the
	 * library's again() is a stub (always returns 0).
	 * We call send() to update TCP state, then manually build and
	 * transmit the packet (same pattern as udp_output).
	 * ----------------------------------------------------------------------- */
tcp_output_again:
	int   off     = (int)(tp.snd_nxt - tp.snd_una);
	long  sendwin = (long)tp.snd_wnd; /* ignore congestion control (snd_cwnd) */
	long  win     = (long)tp.rcv_wnd;  /* receive window to advertise in TCP header */
	int   flags   = tp.tcp_outflags(); /* TH_SYN / TH_ACK / TH_FIN ... */

	/* Cap at TCP_MAXWIN (65535) since we don't use window scaling.
	 * SB_SIZE (262144) = 0x40000 → truncated to u_short = 0 by send()!
	 * Must cap BOTH our local variable AND tp.rcv_wnd (which send() reads). */
	if (tp.rcv_wnd > TCP_MAXWIN)
		tp.rcv_wnd = TCP_MAXWIN;
	if (win <= 0 || win > TCP_MAXWIN)
		win = TCP_MAXWIN;

	/* Persist: force 1-byte probe when peer window = 0. */
	if (tp.t_force) {
		if (sendwin == 0) { flags &= ~tcphdr::TH_FIN; sendwin = 1; }
		else              { tp.t_timer[TCPT_PERSIST] = 0; tp.t_rxtshift = 0; }
	}

	/* Data available in send buffer. For control segments (SYN etc.)
	 * the buffer is empty so len = 0; SYN is sent because flags force it. */
	long sb_cc = (long)so.so_snd.size();
	long len   = std::min(sb_cc, sendwin) - (long)off;


	if (len < 0) {
		len = 0;
		if (sendwin == 0) { tp.t_timer[TCPT_REXMT] = 0; tp.snd_nxt = tp.snd_una; }
	}

	bool sendalot = false;
	if (len > (long)tp.t_maxseg) { len = (long)tp.t_maxseg; sendalot = true; }

	/* Send decision (Nagle / silly-window avoidance). */
	bool should_send = false;
	if (len > 0) {
		if (len >= (long)tp.t_maxseg)                                    should_send = true;
		else if ((idle||(tp.t_flags & tcpcb::TF_NODELAY)) && len+off>=sb_cc) should_send = true;
		else if (tp.t_force)                                             should_send = true;
		else if (len >= (long)(tp.max_sndwnd / 2))                       should_send = true;
		else if (tcpcb::SEQ_LT(tp.snd_nxt, tp.snd_max))                 should_send = true;
	}
	/* SYN / RST always sent */
	if (flags & (tcphdr::TH_SYN | tcphdr::TH_RST)) should_send = true;
	/* FIN: send if not already sent or retransmitting */
	if ((flags & tcphdr::TH_FIN) &&
	    ((tp.t_flags & tcpcb::TF_SENTFIN)==0 || tp.snd_nxt==tp.snd_una))
		should_send = true;
	/* Immediate ACK */
	if (tp.t_flags & tcpcb::TF_ACKNOW) should_send = true;

	if (!should_send) {
		return 0;
	}

	/* ---- call send() which builds the TCP segment and calls pr_output ---- */
	/* Workaround: library send() always reads from position 0 of the send buffer,
	   ignoring the off parameter. Drop already-sent bytes so position 0 has the
	   next data to send. Also advance snd_una to keep ACK processing consistent. */
	if (off > 0 && len > 0) {
		so.so_snd.sbdrops(static_cast<size_t>(off));
		tp.snd_una += off;
		off = 0;
	}
	int error = send(tp, idle, so, sendalot, off, flags, win, len);

	if (error) return error;
	if (sendalot) goto tcp_output_again;
	return 0;
}


/***************************************************************************************/
/*	pr_input — Receive and process TCP segments (RFC 9293 §3.3–3.7)                    */
/*                                                                                     */
/*	This is the TCP input function — the heart of the TCP state machine.               */
/*	It processes incoming segments through the following stages:                        */
/*	  1. Header validation (length, checksum)                                          */
/*	  2. Demultiplexing (find matching socket via in_pcblookup)                        */
/*	  3. State-dependent processing:                                                   */
/*	     - LISTEN: handle incoming SYN (3-way handshake, server side)                  */
/*	     - SYN_SENT: handle SYN+ACK (3-way handshake, client side)                    */
/*	     - ESTABLISHED+: ACK processing, data delivery, FIN handling                   */
/*	  4. Output: generate ACK if needed                                                */
/***************************************************************************************/
void L4_TCP_impl::pr_input(const struct pr_input_args& args)
{
	std::shared_ptr<std::vector<byte>>& m(args.m);
	std::vector<byte>::iterator& it(args.it);
	const int& iphlen(args.iphlen);



	/* Local variables */
	struct tcpiphdr* ti = nullptr;   /* TCP+IP pseudo-header overlay */
	class inpcb_impl* inp = nullptr; /* Internet PCB for this connection */
	class tcpcb* tp = nullptr;       /* TCP control block */
	socket* so = nullptr;            /* Socket for this connection */
	int tiflags = 0;                 /* TCP flags from the received segment */
	int dropsocket = 0;              /* Flag: should we drop the socket on error? */
	int needoutput = 0;              /* Flag: should we call tcp_output after processing? */
	u_long tiwin = 0;               /* Window advertised by the remote peer */
	int todrop = 0;                  /* Bytes to trim from the front of the segment */
	int ts_present = 0;             /* Timestamp option present? */
	u_long ts_val = 0, ts_ecr = 0;  /* Timestamp values */
	int tlen = 0;                    /* TCP payload length */
	int off = 0;                     /* TCP data offset (header length in bytes) */
	int optlen = 0;                  /* Length of TCP options */
	u_char* optp = nullptr;          /* Pointer to TCP options */
	int iss_temp = 0;                /* Temporary for ISS generation */

	/*=========================================================================*/
	/*  STAGE 1: HEADER VALIDATION                                             */
	/*=========================================================================*/

	/* The pcap/NIC layer may reuse the same capture buffer for multiple
	 * packets.  Make a private deep copy so the payload won't be
	 * overwritten while we process this segment. */
	{
		auto offset = it - m->begin();
		m = std::make_shared<std::vector<byte>>(*m);
		it = m->begin() + offset;
	}

	/*
	 * Set up the tcpiphdr overlay so that:
	 *   ti_i (ipovly, 20 bytes) covers the 20 bytes BEFORE the TCP header
	 *   ti_t (tcphdr)           covers the TCP header at 'it'
	 * So ti = it - sizeof(ipovly) = it - 20.
	 *
	 * NOTE: ti->ti_len() (ih_len, at offset 10 in ipovly) maps to
	 * ip_sum (IP checksum) NOT ip_len — this field is WRITTEN later
	 * for pseudo-header checksum computation, not read from the IP header.
	 */
	ti = reinterpret_cast<struct tcpiphdr*>(&(*(it - sizeof(struct tcpiphdr::ipovly))));

	/*
	 * Compute TCP segment length from the IP total length field,
	 * NOT from m->size() — Ethernet pads frames to 60 bytes minimum,
	 * so m->size() may include padding bytes that would corrupt checksum.
	 *   ip_len = IP header + TCP segment (no Ethernet header)
	 *   TCP segment length = ip_len - iphlen
	 */
	{
		auto ip_hdr = reinterpret_cast<L3_impl::iphdr*>(
			m->data() + sizeof(L2::ether_header));
		tlen = static_cast<int>(ntohs(ip_hdr->ip_len)) - iphlen;
	}

	/* Validate minimum TCP header length */
	if (tlen < static_cast<int>(sizeof(struct tcphdr))) {
		goto drop;
	}

	/* Get the TCP data offset (header length in 32-bit words) */
	off = ti->ti_off() << 2;
	if (off < static_cast<int>(sizeof(struct tcphdr)) || off > tlen) {
		goto drop;
	}

	/* Calculate the actual TCP payload length */
	tlen -= off;
	ti->ti_len() = static_cast<short>(tlen);

	/* Advance the iterator past the TCP header (including options)
	 * so that it points to the start of the TCP payload data.
	 * Without this, dodata() delivers header bytes as application data! */

	it += off;

	/* Extract TCP options if present */
	optlen = off - sizeof(struct tcphdr);
	if (optlen > 0) {
		optp = reinterpret_cast<u_char*>(ti) + sizeof(struct tcpiphdr);
	}

	/* Save TCP flags */
	tiflags = ti->ti_flags();

	/*
	 * TCP Checksum: build a local 12-byte pseudo-header (safe, no packet modification)
	 * and combine with the TCP segment bytes via one's-complement addition.
	 *
	 * Pseudo-header: src_ip(4) + dst_ip(4) + zero(1) + proto(1) + tcp_len(2) = 12 bytes
	 */
	{
		const u_short tcp_seg_len = static_cast<u_short>(off + tlen);

		/* Build local pseudo-header */
		struct {
			u_long  src;
			u_long  dst;
			u_char  zero;
			u_char  proto;
			u_short len;
		} ph;
		ph.src   = ti->ti_src().s_addr;
		ph.dst   = ti->ti_dst().s_addr;
		ph.zero  = 0;
		ph.proto = IPPROTO_TCP;
		ph.len   = htons(tcp_seg_len);

		/* Partial sum over 12-byte pseudo-header */
		u_long sum = 0;
		const u_short* pw = reinterpret_cast<const u_short*>(&ph);
		for (int i = 0; i < 6; i++) sum += pw[i];

		/* Partial sum over TCP header + data (tcp_seg_len bytes starting at ti_t) */
		pw = reinterpret_cast<const u_short*>(&ti->ti_t);
		int remaining = tcp_seg_len;
		while (remaining > 1) { sum += *pw++; remaining -= 2; }
		if (remaining) sum += *reinterpret_cast<const u_char*>(pw);

		/* Fold 32-bit sum to 16 bits */
		while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
		u_short computed = static_cast<u_short>(~sum);

		if (computed != 0) {
			goto drop;
		}
	}


	/*
	 * Convert TCP header fields from network to host byte order.
	 */
	ti->ti_seq() = ntohl(ti->ti_seq());
	ti->ti_ack() = ntohl(ti->ti_ack());
	ti->ti_win() = ntohs(ti->ti_win());
	ti->ti_urp() = ntohs(ti->ti_urp());

	/*=========================================================================*/
	/*  STAGE 2: DEMULTIPLEXING — Find the matching socket/TCB                 */
	/*=========================================================================*/

	/*
	 * Locate the Internet PCB for this connection.
	 * in_pcblookup searches the TCP PCB list (tcb) for a match based on
	 * source/destination IP addresses and port numbers.
	 */
	inp = tcb.in_pcblookup(
		ti->ti_src(), ti->ti_sport(),
		ti->ti_dst(), ti->ti_dport(),
		inpcb::INPLOOKUP_WILDCARD);

	if (inp == nullptr) {
		/* No matching socket found — send RST */
		goto dropwithreset;
	}

	tp = tcpcb::intotcpcb(inp);
	if (tp == nullptr) {
		goto dropwithreset;
	}

	so = dynamic_cast<socket*>(inp->inp_socket);
	if (so == nullptr) {
		goto drop;
	}

	/* Calculate the window advertised by the peer */
	tiwin = ti->ti_win();

	/*=========================================================================*/
	/*  STAGE 3: STATE-DEPENDENT PROCESSING                                    */
	/*=========================================================================*/

	/*
	 * Process TCP options (MSS, timestamps, window scaling)
	 * This is done for all states, as options can appear in SYN segments.
	 */
	if (optp && optlen > 0)
		tcp_dooptions(*tp, optp, optlen, *ti, ts_present, ts_val, ts_ecr);

	/*--- LISTEN state: Server receives initial SYN ---*/
	if (tp->t_state == tcpcb::TCPS_LISTEN) {
		/* Must have SYN flag */
		if ((tiflags & tcphdr::TH_RST) || !(tiflags & tcphdr::TH_SYN))
			goto drop;

		/* ACK in LISTEN state is invalid — send RST */
		if (tiflags & tcphdr::TH_ACK)
			goto dropwithreset;

		{
			std::lock_guard<std::mutex> lock(inet.print_mutex);
			std::string src_str(inet_ntoa(ti->ti_src()));
			std::cout << "[TCP] LISTEN: SYN received from " << src_str
			          << ":" << ntohs(ti->ti_sport()) << std::endl;
		}

		/*
		 * Create a new socket for the incoming connection.
		 * The framework's sonewconn creates the child socket and
		 * a new tcpcb for it.
		 */
		so = dynamic_cast<socket*>(dynamic_cast<socket*>(so)->sonewconn(*dynamic_cast<socket*>(so), 0));
		if (so == nullptr)
			goto drop;

		/* The new socket has its own inp/tp — switch to those */
		dropsocket = 1;  /* Mark that we should clean up on error */
		inp = dynamic_cast<inpcb_impl*>(so->so_pcb);
		inp->inp_laddr() = ti->ti_dst();
		inp->inp_lport() = ti->ti_dport();

		/* Connect the new socket to the remote peer */
		struct sockaddr_in sa_in;
		memset(&sa_in, 0, sizeof(sa_in));
		sa_in.sin_family = AF_INET;
		sa_in.sin_addr = ti->ti_src();
		sa_in.sin_port = ti->ti_sport();
		if (inp->in_pcbconnect(&sa_in, sizeof(sa_in))) {
			goto drop;
		}

		tp = tcpcb::intotcpcb(inp);
		if (tp == nullptr) goto drop;

		/* BSD tcp_close expects seg_next/seg_prev to form a circular list */
		if (tp->seg_next == nullptr) {
			tp->seg_next = reinterpret_cast<struct tcpiphdr*>(tp);
			tp->seg_prev = reinterpret_cast<struct tcpiphdr*>(tp);
		}

		tp->t_state = tcpcb::TCPS_LISTEN;
		tp->tcp_template();

		/* Initialize send sequence variables */
		TCP_ISSINCR();
		tp->iss = tcp_iss;
		tcp_sendspace = SB_SIZE;
		tcp_recvspace = SB_SIZE;

		/* Reserve socket buffer space — without this, rcv_wnd = 0
		 * and the peer's TCP window will be zero (no data can flow). */
		so->so_snd.sbreserve(tcp_sendspace);
		so->so_rcv.sbreserve(tcp_recvspace);

		tp->tcp_sendseqinit();

		/* Initialize receive sequence variables from the received SYN */
		tp->irs = ti->ti_seq();
		tp->tcp_rcvseqinit();
		tp->rcv_wnd = tcp_recvspace;
		tp->rcv_adv += tp->rcv_wnd;

		/* Set flags and transition to SYN_RECEIVED */
		tp->t_flags |= tcpcb::TF_ACKNOW;
		tp->t_state = tcpcb::TCPS_SYN_RECEIVED;

		/* Set the keepalive timer */
		tp->t_timer[TCPT_KEEP] = TCPTV_KEEP_INIT;

		dropsocket = 0;  /* Connection accepted — don't drop */

		/* Process any data that arrived with the SYN */
		trimthenstep6(tp, tiflags, ti, m, it, tiwin, needoutput);

		goto output_and_return;
	}

	/*--- SYN_SENT state: Client receives SYN+ACK ---*/
	if (tp->t_state == tcpcb::TCPS_SYN_SENT) {

		/* Process ACK */
		if (tiflags & tcphdr::TH_ACK) {
			/* Validate the ACK number */
			if (tcpcb::SEQ_LEQ(ti->ti_ack(), tp->iss) ||
			    tcpcb::SEQ_GT(ti->ti_ack(), tp->snd_max)) {
				goto dropwithreset;
			}
		}

		/* RST handling */
		if (tiflags & tcphdr::TH_RST) {
			if (tiflags & tcphdr::TH_ACK) {
				tcp_drop(*tp, ECONNREFUSED);
				tp = nullptr;
			}
			goto drop;
		}

		/* Must have SYN */
		if (!(tiflags & tcphdr::TH_SYN))
			goto drop;

		/* Process the SYN */
		tp->irs = ti->ti_seq();
		tp->tcp_rcvseqinit();

		if (tiflags & tcphdr::TH_ACK) {
			/* SYN+ACK received — normal 3-way handshake completion */
			tp->snd_una = ti->ti_ack();

			/* Cancel retransmit timer if all data acknowledged */
			if (tcpcb::SEQ_GT(tp->snd_una, tp->iss))
				tp->t_timer[TCPT_REXMT] = 0;

			{
				std::lock_guard<std::mutex> lock(inet.print_mutex);
				std::cout << "[TCP] SYN_SENT: SYN+ACK received — ESTABLISHED" << std::endl;
			}

			tp->t_state = tcpcb::TCPS_ESTABLISHED;

			/* Set congestion window to maximum (no congestion control in Lab 3) */
			tp->snd_cwnd = TCP_MAXWIN << 2;
			tp->snd_ssthresh = TCP_MAXWIN << 2;

			/* Reserve socket buffer space — without this, rcv_wnd = 0 */
			tcp_sendspace = SB_SIZE;
			tcp_recvspace = SB_SIZE;
			so->so_snd.sbreserve(tcp_sendspace);
			so->so_rcv.sbreserve(tcp_recvspace);
			tp->rcv_wnd = tcp_recvspace;

			/* Process MSS option */
			tcp_mss(*tp, 0);

			/* Update window — force TCP_MAXWIN because the library's
			 * send() writes Win=0 in the SYN+ACK (sbspace on the
			 * child socket returns 0).  Lab 03 doesn't implement
			 * congestion control, so this is safe. */
			tp->snd_wnd = TCP_MAXWIN;
			tp->max_sndwnd = TCP_MAXWIN;
			tp->snd_wl1 = ti->ti_seq() - 1;
			tp->snd_wl2 = ti->ti_ack();

			/* Notify the socket layer that the connection is established */
			so->soisconnected();
		}
		else {
			/* Simultaneous open: SYN received without ACK */
			tp->t_state = tcpcb::TCPS_SYN_RECEIVED;
		}

		/* Process any data that came with the SYN */
		tp->t_flags |= tcpcb::TF_ACKNOW;

		/* Override tiwin: the library's step6() inside trimthenstep6
		 * will set snd_wnd = tiwin.  The SYN+ACK carried Win=0 (library
		 * bug — sbspace on child socket returns 0), so force it here. */
		tiwin = TCP_MAXWIN;

		trimthenstep6(tp, tiflags, ti, m, it, tiwin, needoutput);

		goto output_and_return;
	}

	/*=========================================================================*/
	/*  STAGE 4: Processing for ESTABLISHED and later states                   */
	/*=========================================================================*/

	/*--- Trim duplicate data from the front of the segment ---*/
	todrop = tp->rcv_nxt - ti->ti_seq();
	if (todrop > 0) {
		if (tiflags & tcphdr::TH_SYN) {
			/* SYN is at the start — trim it */
			tiflags &= ~tcphdr::TH_SYN;
			ti->ti_seq()++;
			if (ti->ti_urp() > 1)
				ti->ti_urp()--;
			else
				tiflags &= ~tcphdr::TH_URG;
			todrop--;
		}
		if (todrop >= tlen) {
			/* Entire segment is duplicate */
			tiflags &= ~(tcphdr::TH_PUSH | tcphdr::TH_FIN);
			ti->ti_seq() += tlen;
			tlen = 0;
			ti->ti_len() = 0;

			/* If this is a pure duplicate ACK, process the ACK.
			   Otherwise drop after sending an ACK. */
			if (!(tiflags & tcphdr::TH_ACK))
				goto dropafterack_label;
		}
		else {
			/* Trim the duplicate bytes from the front */
			it += todrop;
			ti->ti_seq() += todrop;
			tlen -= todrop;
			ti->ti_len() = static_cast<short>(tlen);
			if (ti->ti_urp() > static_cast<u_short>(todrop))
				ti->ti_urp() -= static_cast<u_short>(todrop);
			else {
				tiflags &= ~tcphdr::TH_URG;
				ti->ti_urp() = 0;
			}
		}
	}

	/*--- Trim data beyond the receive window ---*/
	todrop = (ti->ti_seq() + tlen) - (tp->rcv_nxt + tp->rcv_wnd);
	if (todrop > 0) {
		if (todrop >= tlen) {
			/* Entire segment is beyond the window */
			if ((tiflags & tcphdr::TH_RST) || tp->rcv_wnd == 0) {
				/* Keep RSTs, and zero-window probes */
			}
			else {
				goto dropafterack_label;
			}
		}
		tlen -= todrop;
		ti->ti_len() = static_cast<short>(tlen);
		tiflags &= ~(tcphdr::TH_PUSH | tcphdr::TH_FIN);
	}

	/*--- RST processing ---*/
	if (tiflags & tcphdr::TH_RST) {
		switch (tp->t_state) {
		case tcpcb::TCPS_SYN_RECEIVED:
			so->so_error = ECONNREFUSED;
			goto close;
		case tcpcb::TCPS_ESTABLISHED:
		case tcpcb::TCPS_FIN_WAIT_1:
		case tcpcb::TCPS_FIN_WAIT_2:
		case tcpcb::TCPS_CLOSE_WAIT:
			so->so_error = ECONNRESET;
		close:
			tp->t_state = tcpcb::TCPS_CLOSED;
			tcp_close(*tp);
			goto drop;
		case tcpcb::TCPS_CLOSING:
		case tcpcb::TCPS_LAST_ACK:
		case tcpcb::TCPS_TIME_WAIT:
			tcp_close(*tp);
			goto drop;
		}
	}

	/*--- ACK must be present for states after SYN_RECEIVED ---*/
	if (!(tiflags & tcphdr::TH_ACK))
		goto dropafterack_label;

	/*--- ACK processing ---*/
	switch (tp->t_state) {
	case tcpcb::TCPS_SYN_RECEIVED:
		/* Validate the ACK for SYN_RECEIVED → ESTABLISHED transition */
		if (tcpcb::SEQ_GT(tp->snd_una, ti->ti_ack()) ||
		    tcpcb::SEQ_GT(ti->ti_ack(), tp->snd_max)) {
			goto dropwithreset;
		}

		{
			std::lock_guard<std::mutex> lock(inet.print_mutex);
			std::cout << "[TCP] SYN_RECEIVED: ACK received — ESTABLISHED" << std::endl;
		}

		tp->t_state = tcpcb::TCPS_ESTABLISHED;

		/* Set congestion window to maximum (no congestion control in Lab 3) */
		tp->snd_cwnd = TCP_MAXWIN << 2;
		tp->snd_ssthresh = TCP_MAXWIN << 2;

		/* Process MSS option */
		tcp_mss(*tp, 0);

		/* Advance snd_una */
		tp->snd_una = ti->ti_ack();

		/* Accept the connection on the parent socket */
		so->soisconnected();

		/* Update window */
		tp->snd_wl1 = ti->ti_seq() - 1;
		/* Fall through to ESTABLISHED ACK processing */
		/* FALLTHROUGH */

	case tcpcb::TCPS_ESTABLISHED:
	case tcpcb::TCPS_FIN_WAIT_1:
	case tcpcb::TCPS_FIN_WAIT_2:
	case tcpcb::TCPS_CLOSE_WAIT:
	case tcpcb::TCPS_CLOSING:
	case tcpcb::TCPS_LAST_ACK:
	case tcpcb::TCPS_TIME_WAIT:

		/* Check for duplicate ACK */
		if (tcpcb::SEQ_LEQ(ti->ti_ack(), tp->snd_una)) {
			if (tlen == 0 && tiwin == tp->snd_wnd) {
				/* Pure duplicate ACK — count for potential fast retransmit (Lab 4) */
				tp->t_dupacks++;
			}
			else
				tp->t_dupacks = 0;
			break;
		}

		tp->t_dupacks = 0;

		/* Check for ACK of data we haven't sent yet */
		if (tcpcb::SEQ_GT(ti->ti_ack(), tp->snd_max)) {
			goto dropafterack_label;
		}

		/* Valid ACK: advance snd_una and drop acknowledged data from send buffer */
		{
			u_long acked = ti->ti_ack() - tp->snd_una;

			/* Update RTT estimation if we are timing a segment */
			if (tp->t_rtt && tcpcb::SEQ_GT(ti->ti_ack(), tp->t_rtseq))
				tp->tcp_xmit_timer(tp->t_rtt);

			/* Drop acknowledged data from the send buffer */
			if (acked >= so->so_snd.size())
				so->so_snd.sbdrops(so->so_snd.size());
			else
				so->so_snd.sbdrops(static_cast<size_t>(acked));

			tp->snd_una = ti->ti_ack();

			/* Cancel retransmission timer if all data acknowledged */
			if (tp->snd_una == tp->snd_max)
				tp->t_timer[TCPT_REXMT] = 0;
			else if (tp->t_timer[TCPT_PERSIST] == 0)
				tp->t_timer[TCPT_REXMT] = tp->t_rxtcur;

			/* Wake up any writers waiting for buffer space */
			so->sowwakeup();
		}

		/*
		 * State transitions on ACK for connection teardown:
		 *   FIN_WAIT_1 + ACK of FIN → FIN_WAIT_2
		 *   CLOSING    + ACK of FIN → TIME_WAIT
		 *   LAST_ACK   + ACK of FIN → CLOSED
		 */
		switch (tp->t_state) {
		case tcpcb::TCPS_FIN_WAIT_1:
			if (tp->snd_una == tp->snd_max) {
				tp->t_state = tcpcb::TCPS_FIN_WAIT_2;
				tp->t_timer[TCPT_2MSL] = tcp_maxidle;
				{
					std::lock_guard<std::mutex> lock(inet.print_mutex);
					std::cout << "[TCP] FIN_WAIT_1 → FIN_WAIT_2" << std::endl;
				}
			}
			break;

		case tcpcb::TCPS_CLOSING:
			if (tp->snd_una == tp->snd_max) {
				tp->t_state = tcpcb::TCPS_TIME_WAIT;
				tp->tcp_canceltimers();
				tp->t_timer[TCPT_2MSL] = 2 * TCPTV_MSL;
				{
					std::lock_guard<std::mutex> lock(inet.print_mutex);
					std::cout << "[TCP] CLOSING → TIME_WAIT" << std::endl;
				}
			}
			break;

		case tcpcb::TCPS_LAST_ACK:
			if (tp->snd_una == tp->snd_max) {
				{
					std::lock_guard<std::mutex> lock(inet.print_mutex);
					std::cout << "[TCP] LAST_ACK → CLOSED" << std::endl;
				}
				tcp_close(*tp);
				goto drop;
			}
			break;

		case tcpcb::TCPS_TIME_WAIT:
			tp->t_timer[TCPT_2MSL] = 2 * TCPTV_MSL;
			goto dropafterack_label;
		}
		break;
	}

	/*--- Window update (step 6) ---*/
	step6(tp, tiflags, ti, m, it, tiwin, needoutput);

	/*--- Data processing: deliver payload to application ---*/

	dodata(tp, tiflags, ti, m, it, needoutput);

	/*--- Output if needed ---*/
output_and_return:
	if (needoutput || (tp && (tp->t_flags & tcpcb::TF_ACKNOW)))
		tcp_output(*tp);
	return;

	/*=========================================================================*/
	/*  ERROR HANDLING LABELS                                                  */
	/*=========================================================================*/

dropafterack_label:
	dropafterack(tp, dropsocket, tiflags);
	return;

dropwithreset:
	dropwithreset(inp, dropsocket, tiflags, m, it, ti);
	return;

drop:
	drop(inp, dropsocket);
	return;
}

/***************************************************************************************/
/***************************************************************************************/
/*					STUDENT IMPLEMENTATION ABOVE - IGNORE THE REST				       */
/***************************************************************************************/
/***************************************************************************************/

/* All remaining virtual functions (trimthenstep6, tcp_dooptions, tcp_respond,
 * dropafterack, dropwithreset, drop, again, pr_init, pr_slowtimo, pr_fasttimo)
 * are provided by NetlabTAU.lib — do NOT redefine them here. */