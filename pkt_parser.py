from eth_parser import eth_parser
from ipv4_parser import ipv4_parser
from ARP_parser import arp_parser




def parser(raw):



    eth = eth_parser(raw)
    after_ethernet = raw[14:]
    ip_header = None
    arp = None
    
    if eth["ethertype_name"] == "IPv4":
        ip_header = ipv4_parser(after_ethernet)
    if eth["ethertype_name"] == "ARP":
        arp = arp_parser(after_ethernet)

    return{
        "ethernet": eth,
        "IPv4" : ip_header,
        "arp" : arp
    }