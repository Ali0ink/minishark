from eth_parser import eth_parser
from ipv4_parser import ipv4_parser
from ARP_parser import arp_parser
from tcp_parser import tcp_parser
from udp_parser import udp_parser
from icmp_parser import icmp_parser


def parser(raw):

    eth_header_len = 14
    eth = eth_parser(raw)
    after_ethernet = raw[eth_header_len:]
    ip_header = None
    arp = None
    tcp_header = None
    udp_header = None
    icmp_header = None

    if eth["eth_type"] == 0x0800:

        ip_header = ipv4_parser(after_ethernet)
        after_ip = ip_header["ip_payload"]

        if ip_header["protocol"] == 6:
            tcp_header = tcp_parser(after_ip)

        elif ip_header["protocol"] == 17:
            udp_header = udp_parser(after_ip)

        elif ip_header["protocol"] == 1:
            icmp_header = icmp_parser(after_ip)


    if eth["eth_type"] == 0x0806:
        arp = arp_parser(after_ethernet)

    return{
        "ethernet": eth,
        "IPv4" : ip_header,
        "arp" : arp,
        "TCP" : tcp_header,
        "UDP" : udp_header,
        "ICMP" : icmp_header
    }