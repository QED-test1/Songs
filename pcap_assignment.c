#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <endian.h>

#define SIZE_ETHERNET 14
#define ETHER_ADDR_LEN 6

struct ethheader {
    u_char ether_dhost[ETHER_ADDR_LEN];
    u_char ether_shost[ETHER_ADDR_LEN];
    u_short ether_type;
};

struct ipheader {
#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned int iph_ihl:4;
    unsigned int iph_ver:4;
#else
    unsigned int iph_ver:4;
    unsigned int iph_ihl:4;
#endif

    unsigned char iph_tos;
    unsigned short int iph_len;
    unsigned short int iph_ident;

#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned short int iph_offset:13;
    unsigned short int iph_flag:3;
#else
    unsigned short int iph_flag:3;
    unsigned short int iph_offset:13;
#endif

    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short int iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};

struct tcpheader {
    u_short th_sport;
    u_short th_dport;
    u_int th_seq;
    u_int th_ack;

#if __BYTE_ORDER == __LITTLE_ENDIAN
    u_char th_x2:4;
    u_char th_off:4;
#else
    u_char th_off:4;
    u_char th_x2:4;
#endif

    u_char th_flags;
    u_short th_win;
    u_short th_sum;
    u_short th_urp;
};

void print_mac(const u_char *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_http_message(const u_char *payload, int payload_len) {
    for (int i = 0; i < payload_len; i++) {
        if (payload[i] >= 32 && payload[i] <= 126) {
            printf("%c", payload[i]);
        } else if (payload[i] == '\n' || payload[i] == '\r' || payload[i] == '\t') {
            printf("%c", payload[i]);
        } else {
            printf(".");
        }
    }
    printf("\n");
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args;

    if (header->caplen < SIZE_ETHERNET) {
        return;
    }

    struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    struct ipheader *ip = (struct ipheader *)(packet + SIZE_ETHERNET);
    int ip_header_len = ip->iph_ihl * 4;

    if (ip_header_len < 20) {
        return;
    }

    if (header->caplen < (bpf_u_int32)(SIZE_ETHERNET + ip_header_len)) {
        return;
    }

    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    struct tcpheader *tcp = (struct tcpheader *)(packet + SIZE_ETHERNET + ip_header_len);
    int tcp_header_len = tcp->th_off * 4;

    if (tcp_header_len < 20) {
        return;
    }

    int header_total_len = SIZE_ETHERNET + ip_header_len + tcp_header_len;

    if (header->caplen < (bpf_u_int32)header_total_len) {
        return;
    }

    int total_ip_len = ntohs(ip->iph_len);
    int payload_len = total_ip_len - ip_header_len - tcp_header_len;

    if (payload_len <= 0) {
        return;
    }

    const u_char *payload = packet + header_total_len;

    int captured_payload_len = (int)header->caplen - header_total_len;
    if (payload_len > captured_payload_len) {
        payload_len = captured_payload_len;
    }

    if (payload_len <= 0) {
        return;
    }

    printf("\n================ Captured TCP Packet ================\n");

    printf("[Ethernet Header]\n");
    printf("Source MAC      : ");
    print_mac(eth->ether_shost);
    printf("\n");

    printf("Destination MAC : ");
    print_mac(eth->ether_dhost);
    printf("\n\n");

    printf("[IP Header]\n");
    printf("Source IP       : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Destination IP  : %s\n\n", inet_ntoa(ip->iph_destip));

    printf("[TCP Header]\n");
    printf("Source Port     : %d\n", ntohs(tcp->th_sport));
    printf("Destination Port: %d\n\n", ntohs(tcp->th_dport));

    printf("[HTTP Message]\n");
    print_http_message(payload, payload_len);

    printf("=====================================================\n");
}

int main(int argc, char *argv[]) {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;

    bpf_u_int32 net = 0;
    bpf_u_int32 mask = 0;

    char filter_exp[] = "tcp port 80 or tcp port 8080";

    if (argc != 2) {
        printf("Usage: sudo %s <interface>\n", argv[0]);
        printf("Example: sudo %s ens33\n", argv[0]);
        return 1;
    }

    char *dev = argv[1];

    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        net = 0;
        mask = 0;
    }

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);

    if (handle == NULL) {
        fprintf(stderr, "Could not open device %s: %s\n", dev, errbuf);
        return 2;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Could not parse filter %s: %s\n",
                filter_exp, pcap_geterr(handle));
        pcap_close(handle);
        return 3;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Could not install filter %s: %s\n",
                filter_exp, pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return 4;
    }

    printf("Start sniffing on interface: %s\n", dev);
    printf("Filter: %s\n", filter_exp);
    printf("Press Ctrl + C to stop.\n");

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);

    return 0;
}