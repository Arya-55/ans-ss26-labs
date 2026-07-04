from util import controller

class ArpController(controller.Client):
    
    def __init__(self):
        print("Hello from the ArpController")
        super().__init__("s1", topo="log/topology.json")
        # setting up flooding and the dmac table for forwarding
        super().setup()
        self.setup_arp()


    def setup_arp(self):
        """Setup a static IP/MAC binding for the hosts in the topology"""
        print(f"[{self.sw}] setting up static mac/port for topology {self.topo_json}")
        hosts = super().topo.get_hosts_connected_to(self.sw)
        for host in hosts:
            super().table_add("ipmac", "arpReply", [super().topo.get_host_ip(host)], [super().topo.get_host_mac(host)])


if __name__ == "__main__":
    c = controller.App(ArpController())
