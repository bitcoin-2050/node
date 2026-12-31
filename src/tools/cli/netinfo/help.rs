//! `-netinfo help`: the text, the examples naming this program.

use crate::tools::CLI_NAME;

/// The help of `-netinfo`, `{cli}` standing for the program's name.
const NETINFO_HELP: &str = r#"-netinfo (level [outonly]) | help

Shows the peers of the node on one screen, for a person to read: a program calls getpeerinfo and getnetworkinfo instead, where all of it comes from.
The form may change with any version.
A number from 0 to 4 says how much is shown; one above 4 is read as 4, up to 255.
After a number, "outonly" leaves out the peers that connected by themselves.
Whatever comes after these two is not read.
With watch(1), on Linux, the screen follows the node: the last example shows how.

Arguments:
1. level (integer 0-4, optional)  How much is shown (default 0):
                                  0 - how many peers there are on each network, and the addresses of this node
                                  1 - each peer before that, without its address or its version
                                  2 - each peer with its address
                                  3 - each peer with its version
                                  4 - each peer with both
2. outonly ("outonly" or "o", optional) Leaves out the peers that connected by themselves, for a node that has many.
                                        It comes after a level.

help ("help" or "h", optional) Shows this text.

Result:

* From level 1 on, a line for each peer, in the order of the direction, then of the quickest answer:

  Column   What it says
  ------   ------------
  <->      Who connected
           "in"  - the peer did
           "out" - this node did
  type     What the connection is for
           "full"   - blocks, transactions and addresses, as most are
           "block"  - blocks alone
           "manual" - a peer that the operator named, with addnode, -addnode or -connect
           "feeler" - to try an address, and no more
           "addr"   - to ask for addresses, and no more
           "priv"   - to send a transaction of this node without saying whose it is
  net      The network: "ipv4", "ipv6", "onion", "i2p", "cjdns", or "npr" for one that not everybody reaches
  serv     What the peer offers
           "n" - NETWORK: every block
           "b" - BLOOM: the filters of light wallets (BIP111)
           "w" - WITNESS: the witnesses of blocks and transactions
           "c" - COMPACT_FILTERS: the filters of the blocks (BIP157, BIP158)
           "l" - NETWORK_LIMITED: the last 288 blocks, two days of them
           "2" - P2P_V2: an encrypted connection (BIP324)
           "u" - UNKNOWN: something this program does not know
  v        1 for a connection in clear, 2 for an encrypted one
  mping    The quickest answer to a ping, in milliseconds
  ping     The last answer to a ping, in milliseconds
  send     How long ago something was sent to it, in seconds
  recv     How long ago it sent something, in seconds
  txn      How long ago it was the first to give a transaction that the node took, in minutes
           "*" - it is told of no transaction (getpeerinfo "relaytxes" is false)
  blk      How long ago it was the first to give a block, in minutes
  hb       New blocks sent at once, without being asked for (BIP152)
           "." (to)   - this node asked it to
           "*" (from) - it asked this node to
  addrp    How many addresses it gave that were looked at
           "." - it is told of no address (getpeerinfo "addr_relay_enabled" is false)
  addrl    How many of its addresses were left aside, because they came too fast
  age      For how long it has been connected, in minutes
  asmap    The operator whose network its address belongs to, from the map of -asmap (only with this option)
  id       Its number, in the order in which the peers came since the start
  address  Its address, with its port
  version  The version of the protocol that it speaks, then its name, as in "70016/Satoshi:21.0.0/"

* How many peers there are on each network, how many are there for blocks alone, and how many were named by the operator.

* The addresses that this node tells its peers it has, each with its port and its score.

Examples:

How many peers, and the addresses of this node
> {cli} -netinfo

Each peer too, without its address or its version
> {cli} -netinfo 1

All there is
> {cli} -netinfo 4

All there is, for the peers that this node chose
> {cli} -netinfo 4 outonly

A screen that follows the node, on Linux; --interval says how fast
> watch --interval 1 --no-title {cli} -netinfo 4

This text
> {cli} -netinfo help
"#;

/// The help `-netinfo help` prints, without the newline the printing adds.
#[must_use]
pub fn netinfo_help() -> String {
    NETINFO_HELP.replace("{cli}", CLI_NAME)
}
