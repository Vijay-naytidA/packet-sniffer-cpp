// main.cpp
#include <pcap.h>
#include <iostream>
#include <iomanip>
#include <cstring>
#include <winsock2.h> // for ntohs, ntohl
#include <ws2tcpip.h>
#pragma comment(lib, "wpcap.lib")
#pragma comment(lib, "Packet.lib")
#pragma comment(lib, "Ws2_32.lib")

using namespace std;

#define SNAP_LEN 65536

// Ethernet header (14 bytes)
#pragma pack(push, 1)
struct eth_header {
    uint8_t  dest[6];
    uint8_t  src[6];
    uint16_t ether_type; // network byte order
};

// IPv4 header (min 20 bytes)
struct ipv4_header {
    uint8_t  version_ihl; // version (4 bits) + IHL (4 bits)
    uint8_t  tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
};

// TCP header (min 20 bytes)
struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset_reserved;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
};

// UDP header (8 bytes)
struct udp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};

// ICMP header (min 4 bytes)
struct icmp_header {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
};
#pragma pack(pop)

string mac_to_string(const uint8_t* mac) {
    char buf[32];
    sprintf_s(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return string(buf);
}

string ip_to_string(uint32_t ip) {
    struct in_addr in;
    in.s_addr = ip;
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &in, buf, INET_ADDRSTRLEN);
    return string(buf);
}

void print_packet_summary(const struct pcap_pkthdr* header, const uint8_t* pkt_data, unsigned long pkt_num) {
    // Parse Ethernet header
    if (header->len < sizeof(eth_header)) return;
    const eth_header* eth = (const eth_header*)pkt_data;
    uint16_t ether_type = ntohs(eth->ether_type);

    cout << "[" << pkt_num << "] " << fixed << setprecision(6) << header->ts.tv_sec << "." << setw(6) << header->ts.tv_usec << "  ";
    cout << mac_to_string(eth->src) << " -> " << mac_to_string(eth->dest) << "  ";

    // IPv4
    if (ether_type == 0x0800 && header->len >= sizeof(eth_header) + sizeof(ipv4_header)) {
        const ipv4_header* ip = (const ipv4_header*)(pkt_data + sizeof(eth_header));
        uint8_t version = ip->version_ihl >> 4;
        uint8_t ihl = ip->version_ihl & 0x0F;
        uint16_t total_len = ntohs(ip->total_length);
        string src = ip_to_string(ip->src_addr);
        string dst = ip_to_string(ip->dst_addr);

        cout << "IPv4 " << src << " -> " << dst << "  TTL=" << (int)ip->ttl << "  Proto=" << (int)ip->protocol << "  ";

        // Transport
        const uint8_t* l4ptr = pkt_data + sizeof(eth_header) + ihl * 4;
        if (ip->protocol == 6 && header->len >= (l4ptr - pkt_data) + sizeof(tcp_header)) { // TCP
            const tcp_header* tcp = (const tcp_header*)l4ptr;
            uint16_t srcp = ntohs(tcp->src_port);
            uint16_t dstp = ntohs(tcp->dst_port);
            bool syn = tcp->flags & 0x02;
            bool ack = tcp->flags & 0x10;
            bool fin = tcp->flags & 0x01;
            cout << "TCP " << srcp << " -> " << dstp << " Flags=" << (syn ? "SYN," : "") << (ack ? "ACK," : "") << (fin ? "FIN" : "");
        }
        else if (ip->protocol == 17 && header->len >= (l4ptr - pkt_data) + sizeof(udp_header)) { // UDP
            const udp_header* udp = (const udp_header*)l4ptr;
            uint16_t srcp = ntohs(udp->src_port);
            uint16_t dstp = ntohs(udp->dst_port);
            cout << "UDP " << srcp << " -> " << dstp;
        }
        else if (ip->protocol == 1 && header->len >= (l4ptr - pkt_data) + sizeof(icmp_header)) {
            const icmp_header* icmp = (const icmp_header*)l4ptr;
            cout << "ICMP Type=" << (int)icmp->type << " Code=" << (int)icmp->code;
        }
        else {
            cout << "Proto=" << (int)ip->protocol;
        }
    }
    else if (ether_type == 0x0806) {
        cout << "ARP";
    }
    else if (ether_type == 0x86DD) {
        cout << "IPv6 (not parsed)";
    }
    else {
        cout << "EtherType=0x" << hex << ether_type << dec;
    }
    cout << endl;
}

// global packet counter
static unsigned long pkt_count = 0;

void packet_handler(u_char* user, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    pkt_count++;
    print_packet_summary(pkthdr, packet, pkt_count);
    // You can store stats in 'user' or global structures if desired
}

int main() {
    pcap_if_t* alldevs;
    pcap_if_t* d;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        cerr << "Error finding devices: " << errbuf << endl;
        return 1;
    }

    cout << "Available interfaces:\n";
    int i = 0;
    for (d = alldevs; d != NULL; d = d->next) {
        cout << ++i << ". " << (d->name ? d->name : "unknown");
        if (d->description) cout << " (" << d->description << ")";
        cout << endl;
    }
    if (i == 0) {
        cerr << "No interfaces found! Make sure Npcap is installed and you run as Administrator.\n";
        pcap_freealldevs(alldevs);
        return 1;
    }

    int choice;
    cout << "Select interface [1-" << i << "]: ";
    cin >> choice;
    if (choice < 1 || choice > i) {
        cerr << "Invalid choice\n";
        pcap_freealldevs(alldevs);
        return 1;
    }

    // pick chosen device
    d = alldevs;
    for (int j = 1; j < choice; j++) d = d->next;

    // open device
    pcap_t* handle = pcap_open_live(d->name, SNAP_LEN, 1, 1000, errbuf);
    if (!handle) {
        cerr << "pcap_open_live failed: " << errbuf << endl;
        pcap_freealldevs(alldevs);
        return 1;
    }

    cout << "Listening on " << d->name << " ... Press Ctrl+C to stop.\n";

    // capture loop (NULL user arg, callback packet_handler)
    pcap_loop(handle, 0, packet_handler, NULL);

    pcap_close(handle);
    pcap_freealldevs(alldevs);
    return 0;
}

