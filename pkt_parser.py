from eth_parser import eth_parser


def parser(raw):

    eth = eth_parser(raw)


    return{
        "ethernet": eth
    }