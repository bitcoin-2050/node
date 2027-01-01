# Bitcoin 2050

[![tests](https://github.com/bitcoin-2050/node/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/node/actions/workflows/tests.yml) [![release](https://img.shields.io/github/v/release/bitcoin-2050/node)](https://github.com/bitcoin-2050/node/releases/latest) [![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/bitcoin-2050/node/blob/main/LICENSE)

![The Bitcoin 2050 node receives every block, checks it, refuses the false ones, and serves your wallet, your miners and your programs.](https://bitcoin2050.org/pictures/node/cover.svg)

A Bitcoin node is a program that receives every block, checks it, and refuses the false ones: with your own, you ask nobody whether a payment is good. This one is written in Rust. It also keeps your wallet, gives work to miners and answers your programs.

It runs on Linux, macOS and Windows. You need Git, Rust 1.100 or later and a C compiler:

```sh
git clone https://github.com/bitcoin-2050/node
cd node
cargo build --release
```

**Try it first on a network of your own**, where nobody else is, coins are worth nothing and there is nothing to download. This starts the node, which stays in its terminal:

```sh
./target/release/bitcoin2050d -regtest
```

In another terminal, in the same folder, make a wallet, mine your first coins, look at them, and stop the node:

```sh
./target/release/bitcoin2050-cli -regtest createwallet savings
./target/release/bitcoin2050-cli -regtest -generate 101
./target/release/bitcoin2050-cli -regtest getbalance
./target/release/bitcoin2050-cli -regtest stop
```

The last two answer:

```text
50.00000000
Bitcoin 2050 stopping
```

The coins of a block can be spent once a hundred others have come after it: 101 blocks make the first 50 yours. Start the node again, and your blocks are still there. `loadwallet savings` opens the wallet again: the node does not do it by itself.

**Then follow the real network.** Keep 25 GB of disk free, and leave the node on: the whole chain, about 800 GB, comes through your connection once.

```sh
./target/release/bitcoin2050d
```

`./target/release/bitcoin2050-cli -getinfo` says where it is: `Blocks` is the last block checked, `Headers` the last one known, `Verification progress` how much of the chain is checked. The node is ready when `Headers` has stopped growing and `Blocks` has caught up with it. Stop it with Ctrl-C or with `stop`, as above: it goes on from there the next time.

| You want to | Look at |
| --- | --- |
| do these steps one by one, on Windows too | [Build it and run it](https://github.com/bitcoin-2050/docs/blob/main/guide/node/run-it.md) |
| know how long the first start takes, or make it shorter | [The first start](https://github.com/bitcoin-2050/docs/blob/main/guide/node/first-start.md) |
| receive and send bitcoins | [The wallet](https://github.com/bitcoin-2050/docs/blob/main/guide/node/wallet.md), then [Keep your wallet safe](https://github.com/bitcoin-2050/docs/blob/main/guide/node/wallet-safety.md) |
| change a setting | [Settings](https://github.com/bitcoin-2050/docs/blob/main/guide/node/settings.md) |
| write a program that asks it things | [JSON-RPC](https://github.com/bitcoin-2050/docs/blob/main/guide/node/rpc.md), [REST](https://github.com/bitcoin-2050/docs/blob/main/guide/node/rest.md), [new blocks as they come](https://github.com/bitcoin-2050/docs/blob/main/guide/node/news.md) |
| look up an address or a transaction | [Look into the chain](https://github.com/bitcoin-2050/docs/blob/main/guide/node/explore.md) |
| give work to a miner | [Mine with it](https://github.com/bitcoin-2050/docs/blob/main/guide/node/mine.md) |
| hide where your node is | [Go through Tor](https://github.com/bitcoin-2050/docs/blob/main/guide/node/tor.md) |
| keep every old block | [History and pruning](https://github.com/bitcoin-2050/docs/blob/main/guide/node/history.md) |
| know what it does not do yet, or does differently | [Not there yet](https://github.com/bitcoin-2050/docs/blob/main/guide/node/not-yet.md) |
| repair something | [When something goes wrong](https://github.com/bitcoin-2050/docs/blob/main/guide/node/trouble.md) |
| see all that it can do, one line each | [CHANGELOG.md](CHANGELOG.md) |

**Nothing to build: there is an image**, for 64-bit Intel, AMD and ARM computers. [Docker and Kubernetes](https://github.com/bitcoin-2050/docs/blob/main/guide/node/docker.md) says how to keep its data, use Compose or a cluster, and run it on a Raspberry Pi:

```sh
docker run --detach --name my-node --stop-timeout 600 --publish 8333:8333 \
  --volume bitcoin2050:/home/bitcoin2050/.bitcoin-2050 ghcr.io/bitcoin-2050/bitcoin-node
```

**Want a program that works with it?** The [cookbook](https://bitcoin2050.org/cookbook/bitcoin/) has them ready, to run as they are and to take in your project: [recipes](#recipes).

**Version 1.0.1 corrects the first release**, and runs on the same data: [CHANGELOG.md](CHANGELOG.md) says what changes. How fast it is, beside others, and how that was measured, is on [bitcoin2050.org/speed](https://bitcoin2050.org/speed/).

## Run it

![The node receives every block since 2009, checks them in order, keeps the recent ones and deletes the old ones.](https://bitcoin2050.org/pictures/node/blocks.svg)

On the real network, the node finds its peers, downloads every block since 2009, checks them in order and deletes the old ones as it goes. It takes up to 15 GB of disk on the way, and less than 10 GB once the chain is checked.

| To | Start it with |
| --- | --- |
| keep the whole chain, several hundred GB | `-prune=0` |
| run the scripts of every old block, which takes longer | `-assumevalid=0`. Without it, the node checks everything but the scripts in the blocks under one that the program names, whose history is known to be valid |
| begin from a file of the coins | `-snapshot=<file>`. It must be one of the [snapshots that the node knows](https://github.com/bitcoin-2050/docs/blob/main/guide/node/first-start.md#start-from-a-snapshot): it then checks the history behind it in the background |
| send it to the background, on Linux and macOS | `-daemonwait` |
| practise with other people | `-testnet4` or `-signet`, two public networks whose coins are worth nothing |

`bitcoin2050d -help` lists every option. Those that you want to keep go in `bitcoin.conf`: [Settings](https://github.com/bitcoin-2050/docs/blob/main/guide/node/settings.md) says where that file is.

## Talk to it

![Your programs ask the node over JSON-RPC or REST, and it tells them of new blocks over ZMQ.](https://bitcoin2050.org/pictures/node/talk.svg)

`bitcoin2050-cli help` lists the commands, and `help` followed by one of them explains it. The commands of JSON-RPC, `bitcoin.conf`, REST and ZMQ work the way wallets, explorers and mining software already know. The files on the disk are its own: a program that reads those of another node finds none here, and asks over JSON-RPC.

| Program | For |
| --- | --- |
| `bitcoin2050d` | the node |
| `bitcoin2050-cli` | ask it something from the command line |
| `bitcoin2050-wallet` | work on a wallet file while the node is stopped |
| `bitcoin2050-tx` | make or change a transaction by hand |
| `bitcoin2050-util` | small tools that need no node |

## Behind Tor

![With -proxy and -onlynet=onion, the node calls the others through Tor, and they do not see where you are.](https://bitcoin2050.org/pictures/node/tor.svg)

With a Tor on the same machine, the node asks it for an onion service and calls the onion services of the others, without any option. Tor needs two lines in its `torrc`, `ControlPort 9051` and `CookieAuthentication 1`, and the user of the node must be allowed to read Tor's cookie. If Tor has a password instead, give it with `-torpassword`.

Your other peers still see where you are. To hide it, send the connections to the internet through Tor, and name one onion service to start from, the first time:

```sh
./target/release/bitcoin2050d -proxy=127.0.0.1:9050 -onlynet=onion -seednode=<address>.onion
```

Behind `-proxy`, the node does not listen to others, and Tor looks up the names of the peers. Add `-bind=127.0.0.1=onion` to be reached through its onion service, and by nothing else. [Go through Tor](https://github.com/bitcoin-2050/docs/blob/main/guide/node/tor.md) says how to check it, and what still goes straight.

## Recipes

Whole programs that work with a node, to run as they are and to take in your project, once you have [the command](https://bitcoin2050.org/cookbook/#play-one): `cookbook play watch-node`.

| You want to | Take |
| --- | --- |
| hear of blocks and transactions, for days | [watch-node](https://bitcoin2050.org/cookbook/zmtp/watch-node/) |
| know each new block, without asking the node | [follow-node](https://bitcoin2050.org/cookbook/block-files/follow-node/) |
| know that your node is well | [node-health](https://bitcoin2050.org/cookbook/ipc/node-health/) |
| know which orders are paid | [shop-watch](https://bitcoin2050.org/cookbook/together/shop-watch/) |
| mine the next block of a node, on regtest | [mine-next-block](https://bitcoin2050.org/cookbook/block-template/mine-next-block/) |
| mine on the blocks that a node prepares | [solo-miner](https://bitcoin2050.org/cookbook/ipc/solo-miner/) |
| have a second opinion on each block | [second-opinion](https://bitcoin2050.org/cookbook/validation/second-opinion/) |
| save the blocks of a damaged disk | [rescue-blocks](https://bitcoin2050.org/cookbook/block-files/rescue-blocks/) |
| test your application on a Bitcoin of your own | [private-chain](https://bitcoin2050.org/cookbook/block-template/private-chain/) |

[All those for Bitcoin](https://bitcoin2050.org/cookbook/bitcoin/), and [every recipe](https://bitcoin2050.org/cookbook/all/) of the book.

## Built from parts you can use

The rules, the storage and the network code are libraries of their own, each with its repository. The [guide](https://github.com/bitcoin-2050/docs) explains them.

## Test it

```sh
cargo test
```

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) first. For a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Copyright 2026 Mounir R'Quiba. [AGPL-3.0 or later](LICENSE). The site of the project is [bitcoin2050.org](https://bitcoin2050.org).
