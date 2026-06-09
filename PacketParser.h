#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include <pcap.h>

class PacketParser {
public:
    static void packetHandler(
        u_char* userData,
        const struct pcap_pkthdr* pkthdr,
        const u_char* packet
    );

    static void printStatistics();

private:
    static int totalPackets;
    static int tcpPackets;
    static int udpPackets;
    static int dnsPackets;
};

#endif