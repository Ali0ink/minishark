from eth_parser import eth_parser
from ipv4_parser import ipv4_parser


def parser(raw):

    eth = eth_parser(raw)
    ip_buf = raw[14:]
    ip_header = ipv4_parser(ip_buf)


    return{
        "ethernet": eth,
        "IPv4" : ip_header
    }