#include "PacketParser.h"

#include <iostream>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/ethernet.h>

using namespace std;

int PacketParser::totalPackets = 0;
int PacketParser::tcpPackets = 0;
int PacketParser::udpPackets = 0;
int PacketParser::dnsPackets = 0;

void PacketParser::packetHandler(
    u_char* userData,
    const struct pcap_pkthdr* pkthdr,
    const u_char* packet)
{
    totalPackets++;

    struct ether_header* eth =
        (struct ether_header*)packet;

    if (ntohs(eth->ether_type) != ETHERTYPE_IP)
        return;

    struct ip* ipHeader =
        (struct ip*)(packet + sizeof(struct ether_header));

    char srcIP[INET_ADDRSTRLEN];
    char dstIP[INET_ADDRSTRLEN];

    inet_ntop(
        AF_INET,
        &(ipHeader->ip_src),
        srcIP,
        INET_ADDRSTRLEN);

    inet_ntop(
        AF_INET,
        &(ipHeader->ip_dst),
        dstIP,
        INET_ADDRSTRLEN);

    cout << "\n============================\n";
    cout << "Packet #" << totalPackets << "\n";
    cout << "Source IP      : " << srcIP << "\n";
    cout << "Destination IP : " << dstIP << "\n";

    if (ipHeader->ip_p == IPPROTO_TCP)
    {
        tcpPackets++;

        struct tcphdr* tcpHeader =
            (struct tcphdr*)
            (packet
            + sizeof(struct ether_header)
            + ipHeader->ip_hl * 4);

        cout << "Protocol       : TCP\n";
        cout << "Source Port    : "
             << ntohs(tcpHeader->source)
             << "\n";

        cout << "Destination Port : "
             << ntohs(tcpHeader->dest)
             << "\n";
    }
    else if (ipHeader->ip_p == IPPROTO_UDP)
    {
        udpPackets++;

        struct udphdr* udpHeader =
            (struct udphdr*)
            (packet
            + sizeof(struct ether_header)
            + ipHeader->ip_hl * 4);

        cout << "Protocol       : UDP\n";
        cout << "Source Port    : "
             << ntohs(udpHeader->source)
             << "\n";

        cout << "Destination Port : "
             << ntohs(udpHeader->dest)
             << "\n";

        if (ntohs(udpHeader->source) == 53 ||
            ntohs(udpHeader->dest) == 53)
        {
            dnsPackets++;
            cout << "DNS Traffic Detected\n";
        }
    }

    if(totalPackets % 20 == 0)
    {
        printStatistics();
    }
}

void PacketParser::printStatistics()
{
    cout << "\n\n========== Statistics ==========\n";

    cout << "Total Packets : "
         << totalPackets << "\n";

    cout << "TCP Packets   : "
         << tcpPackets << "\n";

    cout << "UDP Packets   : "
         << udpPackets << "\n";

    cout << "DNS Packets   : "
         << dnsPackets << "\n";

    cout << "================================\n";
}