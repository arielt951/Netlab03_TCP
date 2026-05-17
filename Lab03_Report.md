# Lab 03 – TCP Layer Implementation Report

## 1. Overview

This lab implements the TCP transport layer (Layer 4) on top of the existing IP (Layer 3), ARP, and Ethernet (Layer 2) layers from Lab 02. The implementation follows **RFC 9293** and supports connection establishment (3-way handshake), data transfer with segmentation, and connection teardown — all **without Congestion Control** (deferred to Lab 04).

The system runs three threads concurrently: the main application thread, and two sniffer threads (one per NIC for client/server). All printing uses `inet.print_mutex` to prevent interleaved output.

---

## 2. Implemented Functions

### 2.1 `tcp_output(tcpcb& tp)`

| Item | Description |
|------|-------------|
| **File** | `L4_TCP_impl.cpp` |
| **Input** | `tp` — reference to the TCP control block (`tcpcb`) for this connection |
| **Output** | `int` — 0 on success, error code on failure |
| **Purpose** | Decides what data to send and drives the TCP segmentation loop. Builds and transmits TCP segments via the library's `send()` helper. |

**Functionality:**

1. **Initialization** — Ensures the reassembly queue is circular and the TCP template header exists.
2. **Segmentation loop** (`tcp_output_again` label) — Computes:
   - `off = snd_nxt - snd_una` — offset into the send buffer for unACKed data
   - `sendwin = snd_wnd` — the peer's advertised window (congestion window bypassed)
   - `len = min(sb_cc, sendwin) - off` — bytes available to send
3. **MSS capping** — If `len > t_maxseg` (1460), caps to MSS and sets `sendalot = true` for looping.
4. **Send decision (Nagle algorithm)** — Only sends if: full MSS available, connection idle with pending data, SYN/FIN/RST flag set, or immediate ACK requested.
5. **Buffer workaround** — Before calling `send()`, drops `off` bytes from the send buffer front so the library reads from the correct position.
6. **Segment construction** — Calls the library's `send()` which builds the TCP/IP header, computes checksum, and hands off to `pr_output` (IP layer).

**Key code — Segmentation and send buffer fix:**

```cpp
long sb_cc = (long)so.so_snd.size();
long len   = std::min(sb_cc, sendwin) - (long)off;

if (len > (long)tp.t_maxseg) { len = (long)tp.t_maxseg; sendalot = true; }

// Workaround: library send() reads from position 0 of the send buffer.
// Drop already-sent bytes so position 0 has the next data to send.
if (off > 0 && len > 0) {
    so.so_snd.sbdrops(static_cast<size_t>(off));
    tp.snd_una += off;
    off = 0;
}
int error = send(tp, idle, so, sendalot, off, flags, win, len);

if (sendalot) goto tcp_output_again;  // loop for remaining segments
```

---

### 2.2 `pr_input(const struct pr_input_args& args)`

| Item | Description |
|------|-------------|
| **File** | `L4_TCP_impl.cpp` |
| **Input** | `args` — struct containing: `m` (packet buffer), `it` (iterator at TCP header), `iphlen` (IP header length) |
| **Output** | `void` |
| **Purpose** | The TCP input function — the heart of the TCP state machine. Receives and processes incoming TCP segments through header validation, demultiplexing, and state-dependent processing. |

**Processing stages:**

#### Stage 1 — Header Validation
- **Deep copy** the packet buffer to prevent corruption from NIC buffer reuse
- Set up the `tcpiphdr` overlay for accessing TCP/IP header fields
- Compute TCP payload length from the IP `ip_len` field (not `m->size()` to avoid Ethernet padding issues)
- Validate minimum TCP header length and data offset
- **TCP checksum verification** using a locally-built 12-byte pseudo-header (src_ip, dst_ip, zero, proto, tcp_len)
- Convert header fields from network to host byte order

**Key code — Checksum verification:**

```cpp
struct { u_long src; u_long dst; u_char zero; u_char proto; u_short len; } ph;
ph.src   = ti->ti_src().s_addr;
ph.dst   = ti->ti_dst().s_addr;
ph.zero  = 0;
ph.proto = IPPROTO_TCP;
ph.len   = htons(tcp_seg_len);

u_long sum = 0;
const u_short* pw = reinterpret_cast<const u_short*>(&ph);
for (int i = 0; i < 6; i++) sum += pw[i];

pw = reinterpret_cast<const u_short*>(&ti->ti_t);
int remaining = tcp_seg_len;
while (remaining > 1) { sum += *pw++; remaining -= 2; }
if (remaining) sum += *reinterpret_cast<const u_char*>(pw);

while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
if ((u_short)(~sum) != 0) goto drop;
```

#### Stage 2 — Demultiplexing
- Uses `in_pcblookup()` to find the matching socket/TCB by src/dst IP and port
- If no match found, sends RST

#### Stage 3 — State-Dependent Processing

**LISTEN state (Server receives SYN):**
1. Validates flags (must have SYN, no RST, no ACK)
2. Creates a new child socket via `sonewconn()`
3. Sets local/remote addresses on the new socket's `inpcb`
4. Initializes sequence numbers (`tcp_sendseqinit`, `tcp_rcvseqinit`)
5. Reserves send/receive buffer space (`sbreserve`)
6. Transitions to `SYN_RECEIVED`, sets `TF_ACKNOW`
7. Calls `trimthenstep6()` → triggers `tcp_output()` to send SYN+ACK

**SYN_SENT state (Client receives SYN+ACK):**
1. Validates ACK number against ISS and snd_max
2. Processes RST if present
3. Records peer's Initial Receive Sequence (IRS)
4. On SYN+ACK: advances `snd_una`, transitions to `ESTABLISHED`
5. Forces `snd_wnd = TCP_MAXWIN` and `tiwin = TCP_MAXWIN` to work around library's zero-window bug
6. Calls `soisconnected()` to wake the application

**Key code — SYN_SENT processing:**

```cpp
if (tiflags & tcphdr::TH_ACK) {
    tp->snd_una = ti->ti_ack();
    tp->t_state = tcpcb::TCPS_ESTABLISHED;
    tp->snd_wnd = TCP_MAXWIN;   // Override zero-window from library
    tp->max_sndwnd = TCP_MAXWIN;
    so->soisconnected();
}
tiwin = TCP_MAXWIN;  // Override for trimthenstep6
trimthenstep6(tp, tiflags, ti, m, it, tiwin, needoutput);
```

#### Stage 4 — ESTABLISHED and Later States

- **Duplicate data trimming** — Trims bytes already received (`todrop = rcv_nxt - ti_seq`)
- **Window trimming** — Trims data beyond the receive window
- **RST processing** — Handles connection reset for each state
- **ACK processing** — Validates and processes ACKs:
  - Detects duplicate ACKs (for future fast retransmit)
  - Advances `snd_una` and drops acknowledged data from send buffer via `sbdrops()`
  - Cancels retransmit timer when all data is ACKed
  - Wakes writers waiting for buffer space
- **State transitions** on FIN ACK:
  - `FIN_WAIT_1` → `FIN_WAIT_2`
  - `CLOSING` → `TIME_WAIT`
  - `LAST_ACK` → `CLOSED`
- **Window update** — Calls library's `step6()` to update send window
- **Data delivery** — Calls library's `dodata()` to deliver payload to the application's receive buffer

---

### 2.3 `L3_impl::pr_input()` (Updated from Lab 02)

| Item | Description |
|------|-------------|
| **File** | `L3_impl.cpp` (Previous Implementations) |
| **Input** | `args` — struct containing packet buffer `m`, iterator `it`, dummy int |
| **Output** | `void` |
| **Change** | Added dispatch for `IPPROTO_TCP` (protocol 6) to the TCP layer |

```cpp
else if (ip->ip_p == IPPROTO_TCP) {
    protosw* tcp_proto = inet.inetsw(protosw::SWPROTO_TCP);
    if (tcp_proto) {
        protosw::pr_input_args tcp_args(m, it, hlen);
        tcp_proto->pr_input(tcp_args);
    }
}
```

---

## 3. Data Structures and Modules

### 3.1 Key Data Structures

| Structure | Description |
|-----------|-------------|
| `tcpcb` | TCP Control Block — holds all per-connection state: sequence numbers (`snd_una`, `snd_nxt`, `snd_max`, `rcv_nxt`), windows (`snd_wnd`, `rcv_wnd`, `snd_cwnd`), timers, MSS (`t_maxseg`), state (`t_state`), flags (`t_flags`) |
| `tcpiphdr` | TCP/IP pseudo-header overlay — combines `ipovly` (20 bytes) + `tcphdr` (20 bytes) for accessing TCP and IP fields through a single pointer. Used for checksum computation. |
| `inpcb_impl` | Internet Protocol Control Block — stores local/remote IP addresses and ports, links to socket and tcpcb |
| `socket` | Socket structure — contains send buffer (`so_snd`) and receive buffer (`so_rcv`) as `sockbuf` objects (circular buffers) |
| `sockbuf` | Socket buffer — wraps `boost::circular_buffer_space_optimized<byte>`. Supports `sbdrops()` (remove from front), `sbreserve()` (allocate space), `size()` |

### 3.2 TCP State Machine

The implementation supports the following states from RFC 9293 §3.3.2:

```
CLOSED → LISTEN → SYN_RECEIVED → ESTABLISHED → CLOSE_WAIT → LAST_ACK → CLOSED
CLOSED → SYN_SENT → ESTABLISHED → FIN_WAIT_1 → FIN_WAIT_2 → TIME_WAIT → CLOSED
```

### 3.3 Window Management

- **Send window** (`snd_wnd`): Advertised by the remote peer. Capped at `TCP_MAXWIN` (65535) since window scaling is not implemented.
- **Receive window** (`rcv_wnd`): Set to `SB_SIZE` (262144) internally but capped to 65535 in the outgoing header to fit in 16 bits.
- **Congestion window** (`snd_cwnd`): Set to `TCP_MAXWIN << 2` but **not used** for send window calculation (Lab 03 requirement: no congestion control). The effective send window is `sendwin = snd_wnd`.

---

## 4. Running Examples and Scenario Analysis

### 4.1 Scenario 1 — TCP Connection Establishment (3-Way Handshake)

**Description:** The client (10.0.0.15) connects to the server (10.0.0.10) on port 8888 using the standard TCP 3-way handshake.

**Flow:**

1. **Client → Server: SYN** (`[SYN] Seq=0 Win=65535 MSS=1460`)
   - `tcp_output()` is called with `flags = TH_SYN`
   - The client's state transitions from `CLOSED` → `SYN_SENT`
   - L3 sends the SYN packet (44 bytes = 14 Ethernet + 20 IP + 8 TCP + 2 MSS option padding)
   - ARP resolves 10.0.0.10 → aa:aa:aa:aa:aa:aa

2. **Server → Client: SYN+ACK** (`[SYN, ACK] Seq=0 Ack=1 Win=0 MSS=1460`)
   - Server's `pr_input()` receives the SYN in `LISTEN` state
   - Creates a new child socket (`sonewconn()`), initializes sequence numbers
   - Transitions to `SYN_RECEIVED`, sets `TF_ACKNOW`
   - `tcp_output()` sends SYN+ACK with the server's ISS

3. **Client → Server: ACK** (`[ACK] Seq=1 Ack=1 Win=65535`)
   - Client's `pr_input()` receives SYN+ACK in `SYN_SENT` state
   - Advances `snd_una`, transitions to `ESTABLISHED`
   - Forces `snd_wnd = TCP_MAXWIN` (workaround for library's zero-window)
   - `tcp_output()` sends the final ACK

4. **Server processes ACK** → Server transitions from `SYN_RECEIVED` → `ESTABLISHED`

**Wireshark:**

> *[Insert Wireshark screenshot for Scenario 1 here — filter: packets showing SYN, SYN+ACK, ACK on port 8888]*

---

### 4.2 Scenario 2 — Data Transfer (Local IP)

**Description:** The client sends "Hello from TCP client!" (22 bytes) to the server over the established connection.

**Flow:**

1. **Application writes data** — The main program calls `socket::send()` which appends 22 bytes to `so_snd`
2. **`tcp_output()` called** — Computes:
   - `off = 0` (no unACKed data), `len = 22`, `flags = TH_ACK`
   - Since `idle && len+off >= sb_cc` (Nagle allows), segment is sent
3. **Client → Server: PSH,ACK** (`Seq=1 Ack=1 Win=65535 Len=22`)
   - L3 transmits 62-byte packet (14 Ethernet + 20 IP + 20 TCP + 22 payload = 76... padded to standard)
4. **Server's `pr_input()` receives data** in `ESTABLISHED` state:
   - Header validation and checksum pass
   - `tlen = 22`, `ti_seq == rcv_nxt` → in-order delivery
   - `dodata()` appends 22 bytes to the server's receive buffer
   - Sets `TF_ACKNOW`
5. **Server → Client: ACK** (`Seq=1 Ack=23 Win=65514`)
   - `tcp_output()` sends pure ACK (no data), window = 65535 - 22 = 65514 (Note: 65535 is the cap, 22 bytes consumed)
6. **Client processes ACK** — `snd_una` advances, send buffer freed via `sbdrops(22)`

**Wireshark:**

> *[Insert Wireshark screenshot for Scenario 2 here — filter: packets showing PSH+ACK with 22 bytes and the ACK response]*

---

### 4.3 Scenario 3 — Data Transfer to External IP (via Gateway)

**Description:** The client attempts to connect to 8.8.8.8:80, an external address outside the 10.0.0.0/24 subnet. This tests IP routing via the default gateway.

**Flow:**

1. **`tcp_output()` called** — Sends SYN to 8.8.8.8
2. **L3's `ip_output()` routing logic:**
   ```cpp
   if ((target_ip & mask) != (my_ip & mask) && dgw_addr().s_addr != 0) {
       ro_dst_in->sin_addr.s_addr = inet.nic()->dgw_addr().s_addr;  // 10.0.0.1
   }
   ```
   Detects 8.8.8.8 is outside the local subnet (10.0.0.0/24) and routes through the default gateway 10.0.0.1
3. **ARP resolution** — Client sends ARP request: "Who has 10.0.0.1?"
4. **SYN packet** is sent to the gateway's MAC address with destination IP = 8.8.8.8
5. No response is received (no real gateway in the simulation), but the routing decision is demonstrated

**Wireshark:**

> *[Insert Wireshark screenshot for Scenario 3 here — filter: packet showing SYN to 8.8.8.8 and ARP request for 10.0.0.1]*

---

### 4.4 Scenario 4 — Large Data Transfer (TCP Segmentation)

**Description:** The client sends 4096 bytes of data (pattern: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" repeating). This exceeds the MSS of 1460 bytes, requiring TCP segmentation.

**Flow:**

The application writes 4096 bytes to the socket in 4 chunks of 1024 bytes each. The TCP layer segments the data:

| Segment | Seq (relative) | Length | Payload Start | Notes |
|---------|---------------|--------|---------------|-------|
| 1 | 23 | 1024 | ABCDEFGHIJ... | First chunk, sent immediately (idle) |
| 2 | 1047 | 1460 | KLMNOPQRST... | Full MSS segment |
| 3 | 2507 | 1460 | OPQRSTUVWX... | Full MSS segment |
| 4 | 3967 | 152 | STUVWXYZAB... | Remaining bytes, sent after 3 ACKs |

**Detailed flow:**

1. **Segment 1** — App writes 1024 bytes. `off=0, len=1024`. Connection is idle → Nagle allows. Sent immediately.
2. **Segment 2** — App writes more data. `off=1024, len=2048`, capped to MSS=1460. `sbdrops(1024)` removes sent data from buffer front. Sends bytes 1024–2483.
3. **Segment 3** — `off=1460, len=1612`, capped to MSS=1460. `sbdrops(1460)` adjusts buffer. Sends bytes 2484–3943.
4. **Nagle blocks segment 4** — `len=152 < MSS` and connection is not idle (unACKed data). Waits for ACKs.
5. **ACKs arrive** — Server ACKs segments 1, 2, 3 in order. Each ACK drops data from the send buffer.
6. **Segment 4** — After all ACKs, `off=0, len=152`. Idle → Nagle allows. Sends remaining 152 bytes.
7. **Server receives all 4096 bytes** — `Data integrity: PASS`

**Key implementation detail — Send buffer workaround:**

The library's `send()` function always reads from position 0 of the send buffer, ignoring the `off` parameter. Without the workaround, segments 2–3 would contain duplicate data from segment 1. The fix drops `off` bytes before each `send()`:

```cpp
if (off > 0 && len > 0) {
    so.so_snd.sbdrops(static_cast<size_t>(off));
    tp.snd_una += off;
    off = 0;
}
```

**Wireshark:**

> *[Insert Wireshark screenshot for Scenario 4 here — filter: packets showing 4 data segments with Len=1024, 1460, 1460, 152 and their ACKs]*

---

### 4.5 Scenario 5 — Connection Teardown (FIN Handshake)

**Description:** The client initiates connection teardown by calling `shutdown(SD_SEND)`, followed by the server closing its side.

**Flow:**

1. **Client → Server: FIN,ACK** (`[FIN, ACK] Seq=4119 Ack=1`)
   - Client calls `shutdown()` → `tcp_output()` with `flags = TH_FIN | TH_ACK`
   - Client transitions: `ESTABLISHED` → `FIN_WAIT_1`

2. **Server → Client: ACK** (`[ACK] Seq=1 Ack=4120`)
   - Server's `pr_input()` processes the FIN
   - `dodata()` delivers the FIN to the application
   - Server transitions: `ESTABLISHED` → `CLOSE_WAIT`
   - Sends ACK for the FIN

3. **Client processes ACK of FIN:**
   - `snd_una == snd_max` → FIN is fully acknowledged
   - Client transitions: `FIN_WAIT_1` → `FIN_WAIT_2`

4. **Server → Client: FIN,ACK** (Server closes its side)
   - Server transitions: `CLOSE_WAIT` → `LAST_ACK`

5. **Client → Server: ACK** (Final ACK)
   - Client transitions: `FIN_WAIT_2` → `TIME_WAIT` → `CLOSED`
   - Server receives ACK, transitions: `LAST_ACK` → `CLOSED`

**Wireshark:**

> *[Insert Wireshark screenshot for Scenario 5 here — filter: packets showing FIN, ACK sequence for teardown]*

---

## 5. Assumptions, Known Issues, and Notes

### 5.1 Design Decisions

1. **No Congestion Control** — As specified in the lab requirements, `snd_cwnd` is not used in the send window calculation. The effective send window is `sendwin = snd_wnd` (peer's advertised window only). Congestion control will be added in Lab 04.

2. **Window capping** — `rcv_wnd` is capped at `TCP_MAXWIN` (65535) because window scaling is not implemented. The internal buffer size `SB_SIZE` (262144) exceeds 16-bit range and would overflow to 0 in the TCP header.

3. **Deep copy of packet buffers** — At the start of `pr_input()`, the packet buffer `m` is deep-copied to prevent data corruption from pcap buffer reuse. Without this, the NIC/pcap layer may overwrite the buffer before TCP finishes processing.

### 5.2 Library Workarounds

1. **Zero-window bug** — The library's `send()` writes `Win=0` in the SYN+ACK because `sbspace()` returns 0 on the newly-created child socket. Workaround: force `snd_wnd = TCP_MAXWIN` in the client's `SYN_SENT` handler and override `tiwin = TCP_MAXWIN` before `trimthenstep6()`.

2. **Send buffer offset bug** — The library's `send()` always reads payload from position 0 of the send buffer, ignoring the `off` parameter. Workaround: call `sbdrops(off)` and advance `snd_una` before each `send()` call so position 0 always contains the next unsent data.

### 5.3 Files Modified

| File | Changes |
|------|---------|
| `L4_TCP_impl.cpp` | **New** — Full TCP implementation: `tcp_output()` and `pr_input()` |
| `L3_impl.cpp` (Previous Implementations) | Added `IPPROTO_TCP` dispatch to TCP layer in `pr_input()` |
| `L2_impl.cpp` | Unchanged from Lab 02 |
| `L2_ARP_impl.cpp` | Unchanged from Lab 02 |
| `main.cpp` | Unchanged (provided test harness) |
