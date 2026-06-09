#include <iostream>
#include <pcap.h>

#include "PacketParser.h"

using namespace std;

int main()
{
    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_if_t* devices;

    if (pcap_findalldevs(&devices, errbuf) == -1)
    {
        cerr << "Error: "
             << errbuf
             << endl;

        return 1;
    }

    if (devices == nullptr)
    {
        cerr << "No network devices found.\n";
        return 1;
    }

    cout << "Using Device: "
         << devices->name
         << endl;

    pcap_t* handle =
        pcap_open_live(
            devices->name,
            BUFSIZ,
            1,
            1000,
            errbuf);

    if (handle == nullptr)
    {
        cerr << "Unable to open device\n";
        return 1;
    }

    cout << "\nCapturing 100 packets...\n";

    pcap_loop(
        handle,
        100,
        PacketParser::packetHandler,
        nullptr);

    PacketParser::printStatistics();

    pcap_close(handle);
    pcap_freealldevs(devices);

    return 0;
}