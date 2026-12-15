import socket
import sys
from pkt_parser import parser
from sum_display import sum_display

def sniffer(iface):

    s = socket.socket(
        socket.AF_PACKET,
        socket.SOCK_RAW,
        socket.htons(0x0003)
    )

    s.bind((iface, 0))
    print("=======================sniffing started======================\n")

    try:
        while True:
            raw, addr = s.recvfrom(65535)
            pkt = parser(raw)
            print("=======================New Packet======================\n")
            sum_display(pkt)

    except KeyboardInterrupt:
        print("\nSniffing STOPED")

    finally:
        s.close()


if __name__ == "__main__":
    iface = sys.argv[1] if len(sys.argv[1]) > 1 else "lo"
    sniffer(iface)