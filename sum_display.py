def sum_display(pkt):
    eth = pkt["ethernet"]

    src = eth["src_mac"]
    dst = eth["dst_mac"]
    proto_no = eth["eth_type"]
    proto = eth["ethertype_name"]

    print(f"Ethernet :{src} -> {dst} / protocol -> {proto_no:04x};{proto}")