// MIT License
//
// Copyright (c) 2026 Muhammad Awais Khalid
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// This tutorial demonstrates the private area of rte_mbuf.
//
// Every rte_mbuf allocated from a packet mempool has the following memory layout:
//
//   +------------------+----------------------+------------+-------------------------+
//   |  struct rte_mbuf |  private area        |  headroom  |  packet data ...        |
//   |  (128 bytes)     |  (priv_size bytes)   |            |                         |
//   +------------------+----------------------+------------+-------------------------+
//   ^                  ^                      ^            ^
//   mbuf               rte_mbuf_to_priv(mbuf) buf_addr     rte_pktmbuf_mtod(mbuf, ...)
//
// The size of the private area is decided once, when the mempool is created, using the `priv_size`
// argument of rte_pktmbuf_pool_create(). DPDK and the NIC drivers never read or write this area. It
// belongs completely to the application, which makes it a perfect place to store per-packet metadata
// that has to travel with the packet from one pipeline stage to another (e.g. from an RX lcore to a
// worker lcore through a ring buffer).
//
// In this tutorial:
// 1. The RX lcore receives packets, parses the Ethernet/IPv4/TCP/UDP headers once, and writes the result
//    (5-tuple, header offsets, receive timestamp, sequence number etc.) in the private area of the mbuf.
// 2. The mbuf is passed to the worker lcore through a ring buffer.
// 3. The worker lcore reads the metadata directly from the private area. It does not parse the packet
//    headers again. It calculates the RX -> worker latency using the stored timestamp and detects packet
//    losses between the two stages using the stored sequence number.
// 4. The main lcore prints the statistics every second.

#include <iostream>
#include <iomanip>
#include <sstream>
#include <string>
#include <csignal>
#include <vector>
#include <atomic>
#include <cstring>
#include <limits>
#include <thread>
#include <chrono>
#include <netinet/in.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ring.h>
#include <rte_cycles.h>
#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>

constexpr uint32_t MEMORY_POOL_SIZE = 8191;
constexpr uint32_t MEMORY_POOL_CACHE_SIZE = 256;
constexpr uint16_t NUM_QUEUE_RX_DESCRIPTORS = 1024;
constexpr uint32_t RING_BUFFER_SIZE = 4096;
constexpr uint16_t BURST_SIZE = 32;
constexpr uint16_t STATISTICS_INTERVAL_SEC = 1;
constexpr uint32_t DEFAULT_PRINT_PACKETS = 5;
constexpr uint64_t PRIVATE_AREA_MAGIC = 0xDEADBEEFCAFEBABE;

enum class PacketClass : uint8_t
{
    IPV4_TCP = 0,
    IPV4_UDP,
    IPV4_OTHER,
    NON_IPV4,
    COUNT
};

constexpr size_t NUM_PACKET_CLASSES = static_cast<size_t>(PacketClass::COUNT);

const char *packet_class_name(const PacketClass packet_class)
{
    switch (packet_class) {
        case PacketClass::IPV4_TCP:   return "IPv4/TCP";
        case PacketClass::IPV4_UDP:   return "IPv4/UDP";
        case PacketClass::IPV4_OTHER: return "IPv4/Other";
        case PacketClass::NON_IPV4:   return "Non-IPv4";
        default:                      return "Unknown";
    }
}

// This is the per-packet metadata which we are going to store in the private area of every rte_mbuf.
// The RX lcore fills it and the worker lcore reads it.
struct PacketMetadata
{
    uint64_t rx_timestamp_tsc {0};      // TSC (CPU cycle counter) value when the packet was received.
    uint64_t sequence_number {0};       // Receive sequence number assigned by the RX lcore.
    rte_be32_t src_ip {0};              // Network byte order.
    rte_be32_t dst_ip {0};              // Network byte order.
    uint16_t src_port {0};              // Host byte order.
    uint16_t dst_port {0};              // Host byte order.
    uint16_t rx_port_id {0};
    uint16_t rx_queue_id {0};
    uint16_t l3_offset {0};             // Offset of IPv4 header from the start of packet data.
    uint16_t l4_offset {0};             // Offset of TCP/UDP header from the start of packet data.
    uint8_t ip_proto {0};
    PacketClass packet_class {PacketClass::NON_IPV4};
};

// rte_pktmbuf_pool_create() requires the private area size to be a multiple of RTE_MBUF_PRIV_ALIGN,
// otherwise the mempool creation fails with EINVAL.
constexpr uint16_t MBUF_PRIV_SIZE = RTE_ALIGN(sizeof(PacketMetadata), RTE_MBUF_PRIV_ALIGN);
static_assert(MBUF_PRIV_SIZE >= sizeof(PacketMetadata));

struct Statistics
{
    std::atomic<uint64_t> rx_packets {0};
    std::atomic<uint64_t> ring_drops {0};
    std::atomic<uint64_t> small_priv_area_drops {0};
    std::atomic<uint64_t> processed_packets {0};
    std::atomic<uint64_t> sequence_gaps {0};
    std::atomic<uint64_t> class_packets[NUM_PACKET_CLASSES] {};
    std::atomic<uint64_t> latency_sum_cycles {0};
    std::atomic<uint64_t> latency_min_cycles {std::numeric_limits<uint64_t>::max()};
    std::atomic<uint64_t> latency_max_cycles {0};
};

struct RxThreadParams
{
    uint16_t port_id {std::numeric_limits<uint16_t>::max()};
    uint16_t queue_id {0};
};

static std::atomic<bool> exit_indicator {false};
static Statistics statistics;
static rte_mempool *memory_pool {nullptr};
static rte_ring *ring_buffer {nullptr};
static uint32_t num_packets_to_print {DEFAULT_PRINT_PACKETS};

void terminate(int /*signal*/)
{
    exit_indicator.store(true, std::memory_order_relaxed);
}

// rte_mbuf_to_priv() returns a `void *` pointing to the first byte after `struct rte_mbuf`. That is the start
// of the private area. It is simply: RTE_PTR_ADD(mbuf, sizeof(struct rte_mbuf)).
inline PacketMetadata *get_metadata(rte_mbuf *mbuf)
{
    return static_cast<PacketMetadata *>(rte_mbuf_to_priv(mbuf));
}

std::string ipv4_to_string(const rte_be32_t ip)
{
    const uint32_t host_ip = rte_be_to_cpu_32(ip);
    std::ostringstream oss;
    oss << ((host_ip >> 24) & 0xFF) << "." << ((host_ip >> 16) & 0xFF) << "."
        << ((host_ip >> 8) & 0xFF) << "." << (host_ip & 0xFF);
    return oss.str();
}

double cycles_to_microseconds(const uint64_t cycles)
{
    return (static_cast<double>(cycles) * 1000000.0) / static_cast<double>(rte_get_tsc_hz());
}

// Prints the memory layout of an mbuf so that we can see where the private area lives. It also shows that
// rte_pktmbuf_alloc() does NOT clear the private area. Whatever was written there by the previous user of the
// mbuf is still present, so the application must always initialize the private area itself.
bool demonstrate_private_area_layout(rte_mempool *pool)
{
    rte_mbuf *mbuf = rte_pktmbuf_alloc(pool);
    if (mbuf == nullptr) {
        std::cerr << "Unable to allocate mbuf from the memory pool. " << std::endl;
        return false;
    }

    const auto *mbuf_addr = reinterpret_cast<const uint8_t *>(mbuf);
    const auto *priv_addr = reinterpret_cast<const uint8_t *>(rte_mbuf_to_priv(mbuf));
    const auto *buf_addr = reinterpret_cast<const uint8_t *>(mbuf->buf_addr);
    const auto *data_addr = rte_pktmbuf_mtod(mbuf, const uint8_t *);

    std::cout << std::endl;
    std::cout << "rte_mbuf memory layout" << std::endl;
    std::cout << "----------------------------------------------" << std::endl;
    std::cout << " sizeof(struct rte_mbuf):        " << sizeof(rte_mbuf) << " bytes" << std::endl;
    std::cout << " sizeof(PacketMetadata):         " << sizeof(PacketMetadata) << " bytes" << std::endl;
    std::cout << " Requested private area size:    " << MBUF_PRIV_SIZE << " bytes (aligned to "
              << RTE_MBUF_PRIV_ALIGN << ")" << std::endl;
    std::cout << " rte_pktmbuf_priv_size(pool):    " << rte_pktmbuf_priv_size(pool) << " bytes" << std::endl;
    std::cout << " mbuf->priv_size:                " << mbuf->priv_size << " bytes" << std::endl;
    std::cout << " Data room size:                 " << rte_pktmbuf_data_room_size(pool) << " bytes" << std::endl;
    std::cout << " Headroom:                       " << rte_pktmbuf_headroom(mbuf) << " bytes" << std::endl;
    std::cout << " Mempool element size:           " << pool->elt_size << " bytes" << std::endl;
    std::cout << "----------------------------------------------" << std::endl;
    std::cout << " mbuf address:                   " << static_cast<const void *>(mbuf_addr) << " (+0)" << std::endl;
    std::cout << " Private area (rte_mbuf_to_priv):" << static_cast<const void *>(priv_addr)
              << " (+" << (priv_addr - mbuf_addr) << ")" << std::endl;
    std::cout << " Buffer start (mbuf->buf_addr):  " << static_cast<const void *>(buf_addr)
              << " (+" << (buf_addr - mbuf_addr) << ")" << std::endl;
    std::cout << " Packet data (rte_pktmbuf_mtod): " << static_cast<const void *>(data_addr)
              << " (+" << (data_addr - mbuf_addr) << ")" << std::endl;
    std::cout << "----------------------------------------------" << std::endl;

    const bool layout_ok = (priv_addr == mbuf_addr + sizeof(rte_mbuf)) &&
                           (buf_addr == priv_addr + mbuf->priv_size);
    std::cout << " Layout check [mbuf | private area | buffer]: " << (layout_ok ? "OK" : "FAILED") << std::endl;

    // Write a magic value in the private area, free the mbuf and allocate again. The mempool per-lcore cache is
    // LIFO, so we will most likely get the same mbuf back.
    get_metadata(mbuf)->sequence_number = PRIVATE_AREA_MAGIC;
    const rte_mbuf *freed_mbuf = mbuf;
    rte_pktmbuf_free(mbuf);

    mbuf = rte_pktmbuf_alloc(pool);
    if (mbuf == nullptr) {
        std::cerr << "Unable to allocate mbuf from the memory pool. " << std::endl;
        return false;
    }

    if (mbuf == freed_mbuf) {
        const uint64_t value = get_metadata(mbuf)->sequence_number;
        std::cout << " Private area after free + alloc of the same mbuf: 0x" << std::hex << value << std::dec
                  << ((value == PRIVATE_AREA_MAGIC) ? " (NOT cleared -> application must initialize it)" : "")
                  << std::endl;
    } else {
        std::cout << " A different mbuf was returned by the mempool. Skipping private area persistence check." << std::endl;
    }
    std::cout << "----------------------------------------------" << std::endl << std::endl;

    rte_pktmbuf_free(mbuf);
    return layout_ok;
}

// Parses the packet headers once and stores the result in the metadata (private area).
void parse_packet(const rte_mbuf *mbuf, PacketMetadata *metadata)
{
    const uint32_t data_len = rte_pktmbuf_data_len(mbuf);
    if (data_len < sizeof(rte_ether_hdr)) {
        return;
    }

    const auto *eth_hdr = rte_pktmbuf_mtod(mbuf, const rte_ether_hdr *);
    if (eth_hdr->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
        return;
    }

    const uint16_t l3_offset = sizeof(rte_ether_hdr);
    if (data_len < l3_offset + sizeof(rte_ipv4_hdr)) {
        return;
    }

    const auto *ipv4_hdr = rte_pktmbuf_mtod_offset(mbuf, const rte_ipv4_hdr *, l3_offset);
    const uint16_t ipv4_hdr_len = (ipv4_hdr->version_ihl & RTE_IPV4_HDR_IHL_MASK) * RTE_IPV4_IHL_MULTIPLIER;

    metadata->packet_class = PacketClass::IPV4_OTHER;
    metadata->l3_offset = l3_offset;
    metadata->src_ip = ipv4_hdr->src_addr;
    metadata->dst_ip = ipv4_hdr->dst_addr;
    metadata->ip_proto = ipv4_hdr->next_proto_id;

    // Non-first IPv4 fragments do not carry the TCP/UDP header.
    if ((rte_be_to_cpu_16(ipv4_hdr->fragment_offset) & RTE_IPV4_HDR_OFFSET_MASK) != 0) {
        return;
    }

    const uint16_t l4_offset = l3_offset + ipv4_hdr_len;
    if (ipv4_hdr->next_proto_id == IPPROTO_TCP && data_len >= l4_offset + sizeof(rte_tcp_hdr)) {
        const auto *tcp_hdr = rte_pktmbuf_mtod_offset(mbuf, const rte_tcp_hdr *, l4_offset);
        metadata->packet_class = PacketClass::IPV4_TCP;
        metadata->l4_offset = l4_offset;
        metadata->src_port = rte_be_to_cpu_16(tcp_hdr->src_port);
        metadata->dst_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
    } else if (ipv4_hdr->next_proto_id == IPPROTO_UDP && data_len >= l4_offset + sizeof(rte_udp_hdr)) {
        const auto *udp_hdr = rte_pktmbuf_mtod_offset(mbuf, const rte_udp_hdr *, l4_offset);
        metadata->packet_class = PacketClass::IPV4_UDP;
        metadata->l4_offset = l4_offset;
        metadata->src_port = rte_be_to_cpu_16(udp_hdr->src_port);
        metadata->dst_port = rte_be_to_cpu_16(udp_hdr->dst_port);
    }
}

// Stage 1: receive packets, fill the private area of every mbuf and pass the mbufs to the worker lcore.
int rx_routine(void *param)
{
    auto *params = reinterpret_cast<RxThreadParams *>(param);
    const uint16_t port_id = params->port_id;
    const uint16_t queue_id = params->queue_id;

    std::cout << "Starting RX routine. Port Id: " << port_id << " Queue Id: " << queue_id
              << " Logical core id (CPU Id): " << rte_lcore_id() << std::endl;

    rte_mbuf *rx_packets[BURST_SIZE] = {nullptr};
    rte_mbuf *tx_to_ring[BURST_SIZE] = {nullptr};
    uint64_t sequence_number = 0;

    while (!exit_indicator.load(std::memory_order_relaxed)) {
        const uint16_t rx_count = rte_eth_rx_burst(port_id, queue_id, rx_packets, BURST_SIZE);
        if (rx_count == 0) {
            continue;
        }

        const uint64_t rx_timestamp = rte_rdtsc();
        statistics.rx_packets.fetch_add(rx_count, std::memory_order_relaxed);

        uint16_t enqueue_count = 0;
        for (uint16_t i = 0; i < rx_count; ++i) {
            rte_mbuf *mbuf = rx_packets[i];

            // Every mbuf carries the size of its own private area. If a packet comes from a mempool with a smaller
            // private area, writing our metadata would corrupt the packet buffer, so we drop such packets.
            if (mbuf->priv_size < sizeof(PacketMetadata)) {
                statistics.small_priv_area_drops.fetch_add(1, std::memory_order_relaxed);
                rte_pktmbuf_free(mbuf);
                continue;
            }

            // The private area is not reset by DPDK when an mbuf is allocated, so it still contains the metadata of
            // the previous packet which used this mbuf. Reset it before filling.
            PacketMetadata *metadata = get_metadata(mbuf);
            *metadata = PacketMetadata {};

            metadata->rx_timestamp_tsc = rx_timestamp;
            metadata->sequence_number = ++sequence_number;
            metadata->rx_port_id = port_id;
            metadata->rx_queue_id = queue_id;
            parse_packet(mbuf, metadata);

            tx_to_ring[enqueue_count++] = mbuf;
        }

        if (enqueue_count == 0) {
            continue;
        }

        const uint32_t enqueued = rte_ring_enqueue_burst(ring_buffer, reinterpret_cast<void **>(tx_to_ring),
                                                         enqueue_count, nullptr);
        if (enqueued < enqueue_count) {
            statistics.ring_drops.fetch_add(enqueue_count - enqueued, std::memory_order_relaxed);
            rte_pktmbuf_free_bulk(&tx_to_ring[enqueued], enqueue_count - enqueued);
        }
    }

    std::cout << "Exiting RX routine. " << std::endl;
    return 0;
}

void print_packet_metadata(const rte_mbuf *mbuf, const PacketMetadata *metadata, const uint64_t latency_cycles)
{
    std::ostringstream oss;
    oss << "[Worker] Packet #" << metadata->sequence_number
        << " len: " << rte_pktmbuf_pkt_len(mbuf)
        << " class: " << packet_class_name(metadata->packet_class)
        << " port: " << metadata->rx_port_id
        << " queue: " << metadata->rx_queue_id;

    if (metadata->packet_class != PacketClass::NON_IPV4) {
        oss << " " << ipv4_to_string(metadata->src_ip);
        if (metadata->l4_offset != 0) {
            oss << ":" << metadata->src_port;
        }
        oss << " -> " << ipv4_to_string(metadata->dst_ip);
        if (metadata->l4_offset != 0) {
            oss << ":" << metadata->dst_port;
        }
        oss << " proto: " << static_cast<uint32_t>(metadata->ip_proto)
            << " l3_offset: " << metadata->l3_offset
            << " l4_offset: " << metadata->l4_offset;
    }

    oss << " rx->worker latency: " << std::fixed << std::setprecision(3)
        << cycles_to_microseconds(latency_cycles) << " us";
    std::cout << oss.str() << std::endl;
}

void process_packet(rte_mbuf *mbuf, uint64_t &expected_sequence_number, uint32_t &printed_packets)
{
    // No header parsing here. Everything the RX lcore already knew about the packet is in the private area.
    const PacketMetadata *metadata = get_metadata(mbuf);

    const uint64_t latency_cycles = rte_rdtsc() - metadata->rx_timestamp_tsc;
    statistics.latency_sum_cycles.fetch_add(latency_cycles, std::memory_order_relaxed);
    if (latency_cycles < statistics.latency_min_cycles.load(std::memory_order_relaxed)) {
        statistics.latency_min_cycles.store(latency_cycles, std::memory_order_relaxed);
    }
    if (latency_cycles > statistics.latency_max_cycles.load(std::memory_order_relaxed)) {
        statistics.latency_max_cycles.store(latency_cycles, std::memory_order_relaxed);
    }

    // The ring buffer preserves ordering, so a jump in the sequence number means packets were lost between the
    // RX lcore and this worker (e.g. the ring buffer was full).
    if (metadata->sequence_number > expected_sequence_number) {
        statistics.sequence_gaps.fetch_add(metadata->sequence_number - expected_sequence_number,
                                           std::memory_order_relaxed);
    }
    expected_sequence_number = metadata->sequence_number + 1;

    const auto class_index = static_cast<size_t>(metadata->packet_class);
    if (class_index < NUM_PACKET_CLASSES) {
        statistics.class_packets[class_index].fetch_add(1, std::memory_order_relaxed);
    }

    if (printed_packets < num_packets_to_print) {
        print_packet_metadata(mbuf, metadata, latency_cycles);
        ++printed_packets;
    }
}

// Stage 2: consume mbufs from the ring buffer and use the metadata stored in their private area.
int worker_routine(void * /*param*/)
{
    std::cout << "Starting worker routine. Logical core id (CPU Id): " << rte_lcore_id() << std::endl;

    rte_mbuf *packets[BURST_SIZE] = {nullptr};
    uint64_t expected_sequence_number = 1;
    uint32_t printed_packets = 0;

    while (!exit_indicator.load(std::memory_order_relaxed)) {
        const uint32_t count = rte_ring_dequeue_burst(ring_buffer, reinterpret_cast<void **>(packets),
                                                      BURST_SIZE, nullptr);
        if (count == 0) {
            continue;
        }

        for (uint32_t i = 0; i < count; ++i) {
            process_packet(packets[i], expected_sequence_number, printed_packets);
        }

        statistics.processed_packets.fetch_add(count, std::memory_order_relaxed);
        rte_pktmbuf_free_bulk(packets, count);
    }

    std::cout << "Exiting worker routine. " << std::endl;
    return 0;
}

void print_statistics(const uint16_t port_id)
{
    std::cout << "Starting statistics routine on logical core: " << rte_lcore_id() << std::endl;

    while (!exit_indicator.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::seconds(STATISTICS_INTERVAL_SEC));

        const uint64_t processed = statistics.processed_packets.load(std::memory_order_relaxed);
        const uint64_t latency_sum = statistics.latency_sum_cycles.load(std::memory_order_relaxed);
        const uint64_t latency_min = statistics.latency_min_cycles.load(std::memory_order_relaxed);
        const uint64_t latency_max = statistics.latency_max_cycles.load(std::memory_order_relaxed);

        std::cout << std::endl;
        std::cout << "mbuf Private Area Statistics (port Id: " << port_id << ")" << std::endl;
        std::cout << "----------------------------------------------" << std::endl;
        std::cout << " RX packets:                     " << statistics.rx_packets.load(std::memory_order_relaxed) << std::endl;
        std::cout << " Dropped (private area small):   " << statistics.small_priv_area_drops.load(std::memory_order_relaxed) << std::endl;
        std::cout << " Dropped (ring buffer full):     " << statistics.ring_drops.load(std::memory_order_relaxed) << std::endl;
        std::cout << " Processed by worker:            " << processed << std::endl;
        std::cout << " Sequence gaps seen by worker:   " << statistics.sequence_gaps.load(std::memory_order_relaxed)
                  << " (should match ring buffer drops)" << std::endl;
        std::cout << "----------------------------------------------" << std::endl;
        for (size_t i = 0; i < NUM_PACKET_CLASSES; ++i) {
            std::cout << " " << std::left << std::setw(31)
                      << (std::string(packet_class_name(static_cast<PacketClass>(i))) + ":")
                      << std::right << statistics.class_packets[i].load(std::memory_order_relaxed) << std::endl;
        }
        std::cout << "----------------------------------------------" << std::endl;
        if (processed > 0) {
            std::cout << std::fixed << std::setprecision(3);
            std::cout << " RX -> worker latency (min):     " << cycles_to_microseconds(latency_min) << " us" << std::endl;
            std::cout << " RX -> worker latency (avg):     " << cycles_to_microseconds(latency_sum / processed) << " us" << std::endl;
            std::cout << " RX -> worker latency (max):     " << cycles_to_microseconds(latency_max) << " us" << std::endl;
            std::cout.unsetf(std::ios_base::floatfield);
        } else {
            std::cout << " RX -> worker latency:           n/a (no packets processed yet)" << std::endl;
        }
        std::cout << "----------------------------------------------" << std::endl;
    }
}

void cleanup(const uint16_t port_id)
{
    if (rte_eth_dev_is_valid_port(port_id)) {
        rte_eth_dev_stop(port_id);
        rte_eth_dev_close(port_id);
    }

    if (ring_buffer != nullptr) {
        rte_mbuf *packet = nullptr;
        while (rte_ring_dequeue(ring_buffer, reinterpret_cast<void **>(&packet)) == 0) {
            rte_pktmbuf_free(packet);
        }
        rte_ring_free(ring_buffer);
        ring_buffer = nullptr;
    }

    if (memory_pool != nullptr) {
        rte_mempool_free(memory_pool);
        memory_pool = nullptr;
    }

    rte_eal_cleanup();
}

void print_usage(const char *prog_name)
{
    std::cerr << "Usage: " << prog_name
              << " <eal-args> -- --port <pci_address>"
              << " [--print-packets <N>]" << std::endl;
}

int main(int argc, char **argv)
{
    struct sigaction action;
    std::memset(&action, 0, sizeof(struct sigaction));
    action.sa_handler = terminate;
    sigaction(SIGTERM, &action, nullptr);
    sigaction(SIGINT, &action, nullptr);

    std::cout << "Starting DPDK mbuf private area tutorial ... " << std::endl;

    // Initializing the DPDK EAL (Environment Abstraction Layer). This is the first step of a DPDK program before we
    // call any further DPDK API.
    // The arguments passed to this programs are passed to rte_eal_init() DPDK API. A user must pass DPDK EAL arguments
    // before the application arguments. The DPDK EAL arguments and application arguments must be separated by '--'.
    // For example: ./<dpdk_application> --lcores=0,1 -n 4 -- -s 1 -t 2. `--` will tell the rte_eal_init() that all the DPDK
    // EAL arguments are present before this.
    // In the above example the DPDK EAL arguments are --lcores and -n. The user arguments are -s and -t.
    // The details are DPDK EAL arguments is present at: https://doc.dpdk.org/guides/linux_gsg/linux_eal_parameters.html
    int32_t return_val = rte_eal_init(argc, argv);
    if (return_val < 0) {
        std::cerr << "Unable to initialize DPDK EAL (Environment Abstraction Layer). Error code: " << rte_errno << std::endl;
        exit(1);
    }

    // rte_eal_init() DPDK API will return the number of DPDK EAL arguments processed. So we will subtract the number of DPDK EAL
    // arguments from the total arguments and point argv to the first user argument.
    argc -= return_val;
    argv += return_val;

    std::string port;
    for (uint16_t i = 0; i < static_cast<uint16_t>(argc); ++i) {
        if (strcmp(argv[i], "--port") == 0) {
            if ((i + 1) < argc) {
                port = argv[i + 1];
            }
        } else if (strcmp(argv[i], "--print-packets") == 0) {
            if ((i + 1) < argc) {
                try {
                    num_packets_to_print = static_cast<uint32_t>(std::stoul(argv[i + 1]));
                } catch (const std::exception &e) {
                    std::cerr << "Unable to parse --print-packets. Error: " << e.what() << std::endl;
                    rte_eal_cleanup();
                    exit(1);
                }
            }
        }
    }

    if (port.empty()) {
        std::cerr << "Port not specified. " << std::endl;
        print_usage("mbuf-private-area");
        rte_eal_cleanup();
        exit(1);
    }

    // Resolve PCI address to DPDK port id.
    uint16_t port_id = std::numeric_limits<uint16_t>::max();
    if (rte_eth_dev_get_port_by_name(port.c_str(), &port_id) != 0) {
        std::cerr << "Unable to get port id against port: " << port << std::endl;
        rte_eal_cleanup();
        exit(1);
    }
    std::cout << "Port: " << port << " detected. Port Id: " << port_id << std::endl;

    // We need 3 logical cores: main (statistics), RX and worker.
    uint16_t lcore_id = 0;
    std::vector<uint16_t> logical_cores;
    std::cout << "Logical cores ids (CPU ids): ";
    RTE_LCORE_FOREACH(lcore_id) {
        logical_cores.push_back(lcore_id);
        std::cout << lcore_id << " ";
    }
    std::cout << std::endl;

    if (logical_cores.size() < 3) {
        std::cerr << "Insufficient logical cores. Required: 3 (main/statistics, RX, worker). Provided: "
                  << logical_cores.size() << std::endl;
        rte_eal_cleanup();
        exit(1);
    }

    // Creating the memory pool. The 4th argument of rte_pktmbuf_pool_create() is the size of the private area of every
    // mbuf in this pool. Other tutorials pass 0 here. We pass MBUF_PRIV_SIZE so that each mbuf has room for a
    // PacketMetadata structure between `struct rte_mbuf` and the packet buffer.
    memory_pool = rte_pktmbuf_pool_create("mempool_mbuf_priv", MEMORY_POOL_SIZE, MEMORY_POOL_CACHE_SIZE,
                                          MBUF_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (memory_pool == nullptr) {
        std::cerr << "Unable to create memory pool. Error: " << rte_strerror(rte_errno) << std::endl;
        rte_eal_cleanup();
        exit(1);
    }

    if (!demonstrate_private_area_layout(memory_pool)) {
        std::cerr << "mbuf private area layout check failed. " << std::endl;
        cleanup(port_id);
        exit(1);
    }

    // A single producer (RX lcore) single consumer (worker lcore) ring buffer.
    ring_buffer = rte_ring_create("ring_mbuf_priv", RING_BUFFER_SIZE, rte_socket_id(), (RING_F_SP_ENQ | RING_F_SC_DEQ));
    if (ring_buffer == nullptr) {
        std::cerr << "Unable to create ring buffer. Error: " << rte_strerror(rte_errno) << std::endl;
        cleanup(port_id);
        exit(1);
    }

    rte_eth_conf port_conf = {
        .rxmode = {
            .mq_mode = RTE_ETH_MQ_RX_NONE,
        },
        .txmode = {
            .mq_mode = RTE_ETH_MQ_TX_NONE,
        },
    };

    const uint16_t num_rx_queues = 1;
    const uint16_t num_tx_queues = 0;
    if ((return_val = rte_eth_dev_configure(port_id, num_rx_queues, num_tx_queues, &port_conf)) != 0) {
        std::cerr << "Unable to configure port. Port Id: " << port_id
                  << " Return code: " << return_val << std::endl;
        cleanup(port_id);
        exit(1);
    }

    const int16_t port_socket_id = rte_eth_dev_socket_id(port_id);
    const int16_t core_socket_id = static_cast<int16_t>(rte_socket_id());

    // The NIC driver allocates mbufs for received packets from this memory pool, so every received packet will have
    // our private area attached to it.
    return_val = rte_eth_rx_queue_setup(port_id, 0, NUM_QUEUE_RX_DESCRIPTORS,
                                        (port_socket_id >= 0) ? port_socket_id : core_socket_id,
                                        nullptr, memory_pool);
    if (return_val < 0) {
        std::cerr << "Unable to setup Rx queue: 0 Port Id: " << port_id
                  << " Return code: " << return_val << std::endl;
        cleanup(port_id);
        exit(1);
    }

    // Enable promiscuous mode on the port. Not all the DPDK drivers provide the functionality to enable promiscuous mode. So we are going to
    // ignore the result if the API fails.
    return_val = rte_eth_promiscuous_enable(port_id);
    if (return_val < 0) {
        std::cout << "Warning: Unable to set promiscuous mode for port Id: " << port_id
                  << " Return code: " << return_val << " Ignoring ... " << std::endl;
    }

    return_val = rte_eth_dev_start(port_id);
    if (return_val < 0) {
        std::cerr << "Unable to start port. Port Id: " << port_id
                  << " Return code: " << return_val << std::endl;
        cleanup(port_id);
        exit(1);
    }

    std::cout << "Port configuration successful. Port Id: " << port_id << std::endl;

    // Launch the worker first so that it is ready to consume packets as soon as the RX lcore starts producing them.
    if ((return_val = rte_eal_remote_launch(worker_routine, nullptr, logical_cores[2])) != 0) {
        std::cerr << "Unable to launch worker routine on logical core: " << logical_cores[2]
                  << " Return code: " << return_val << std::endl;
        cleanup(port_id);
        exit(1);
    }

    RxThreadParams rx_params;
    rx_params.port_id = port_id;
    rx_params.queue_id = 0;
    if ((return_val = rte_eal_remote_launch(rx_routine, reinterpret_cast<void *>(&rx_params), logical_cores[1])) != 0) {
        std::cerr << "Unable to launch RX routine on logical core: " << logical_cores[1]
                  << " Return code: " << return_val << std::endl;
        exit_indicator.store(true, std::memory_order_relaxed);
        rte_eal_wait_lcore(logical_cores[2]);
        cleanup(port_id);
        exit(1);
    }

    print_statistics(port_id);

    rte_eal_wait_lcore(logical_cores[1]);
    rte_eal_wait_lcore(logical_cores[2]);

    std::cout << "Exiting DPDK mbuf private area tutorial ... " << std::endl;
    cleanup(port_id);
    return 0;
}
