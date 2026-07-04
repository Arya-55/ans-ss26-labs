#include <core.p4>
#include <v1model.p4>

// Task: Extend and L2 switch with ARP resolution support

const bit<16> ETH_TYPE_ARP = 0x0806;
const bit<16> ARP_REQUEST = 1;
const bit<16> ARP_REPLY   = 2;
const bit<32> PKT_INSTANCE_TYPE_REPLICATION = 5;

header ethernet_t {
  bit<48> dstAddr;
  bit<48> srcAddr;
  bit<16> etherType;    // This tells us whether ARP is present
}

header arp_t {
  bit<16> hType;        // Hardware Type
  bit<16> pType;        // Network Protocol Type
  bit<8> hLen;          // Hardware Address Length
  bit<8> pLen;          // Network Protocol Address Length
  bit<16> opCode;       // Operation Code
  bit<48> sha;          // Sender Hardware Address
  bit<32> spa;          // Sender Protocol Address
  bit<48> tha;          // Target Hardware Address
  bit<32> tpa;          // Target Protocol Address
}

struct headers_t {
  ethernet_t ethernet;
  arp_t arp;
}

struct metadata_t { }

parser parse(packet_in pkt, out headers_t hdr,
             inout metadata_t meta, inout standard_metadata_t std) {
  state start {
    transition parse_ethernet;
  }

  // Parse ethernet and move on to arp, if present
  state parse_ethernet {
    pkt.extract(hdr.ethernet);
    transition select(hdr.ethernet.etherType) {
      ETH_TYPE_ARP: parse_arp;
      default: accept;
    }
  }
  
  // parse arp
  state parse_arp {
    pkt.extract(hdr.arp);
    transition accept;
  }
}

control ingress(inout headers_t hdr,
                inout metadata_t meta, inout standard_metadata_t std) { 
  register<bit<16>>(1) flood_mgid;

  // Define actions
  action flood() { flood_mgid.read(std.mcast_grp, 0); }
  action forward(bit<9> port) { std.egress_spec = port; }
  action arpReply(bit<48> tha) {
    // Change operation to REPLY
    hdr.arp.opCode = ARP_REPLY;

    // Rewrite ip adresses in arp header
    bit<32> tmp = hdr.arp.spa;
    hdr.arp.spa = hdr.arp.tpa;
    hdr.arp.tpa = tmp;

    // Rewrite mac addresses (both in arp and ethernet headers)
    hdr.arp.tha = hdr.arp.sha; 
    hdr.arp.sha = tha;
    hdr.ethernet.dstAddr = hdr.ethernet.srcAddr; 
    hdr.ethernet.srcAddr = tha;
  }

  // Apply table to construct arp reply if needed
  table ipmac{
    key            = { hdr.arp.tpa : exact; }
    actions        = { arpReply; NoAction; }
    size           = 4096;
    default_action = NoAction;
  }

  // Apply table on potentially adapted package to determine egress port
  table dmac {
    key            = { hdr.ethernet.dstAddr : exact; }
    actions        = { forward; flood; }
    size           = 4096;
    default_action = flood();
  }

  apply {
    if (hdr.arp.isValid()) {
      ipmac.apply();
    }
    dmac.apply();
  }
}

control egress(inout headers_t hdr,
               inout metadata_t meta, inout standard_metadata_t std) {
  // copied from L2-Switch
  apply {
    if (std.instance_type == PKT_INSTANCE_TYPE_REPLICATION &&
        std.egress_port == std.ingress_port) {
      mark_to_drop(std);
    }
  }
}

control deparse(packet_out pkt, in headers_t hdr) {
  apply {
    pkt.emit(hdr.ethernet);
    pkt.emit(hdr.arp);
  }
}

control no_checksum(inout headers_t hdr, inout metadata_t meta) { apply {  } }

V1Switch(parse(),no_checksum(),ingress(),egress(),no_checksum(),deparse()) main;
