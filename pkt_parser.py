from eth_parser import eth_parser
from ipv4_parser import ipv4_parser
from ARP_parser import arp_parser




def parser(raw):

    eth_header_len = 14
    eth = eth_parser(raw)
    after_ethernet = raw[eth_header_len:]
    ip_header = None
    arp = None

    if eth["eth_type"] == 0x0800:
        ip_header = ipv4_parser(after_ethernet)
    if eth["eth_type"] == 0x0806:
        arp = arp_parser(after_ethernet)

    return{
        "ethernet": eth,
        "IPv4" : ip_header,
        "arp" : arp
    }