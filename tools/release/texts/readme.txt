BITCOIN 2050 {version}

A Bitcoin node is a program that receives every block, checks it, and refuses the false ones: with your own, you ask nobody whether a payment is good. This one also keeps your wallet, gives work to miners and answers your programs.

https://bitcoin2050.org


TRY IT, on a network of your own

Nobody else is there, coins are worth nothing, and there is nothing to download. In a terminal, in this folder, start the node, which stays there:

    {here}bitcoin2050d -regtest

In another terminal, in the same folder, make a wallet, mine your first coins, look at them, and stop the node:

    {here}bitcoin2050-cli -regtest createwallet savings
    {here}bitcoin2050-cli -regtest -generate 101
    {here}bitcoin2050-cli -regtest getbalance
    {here}bitcoin2050-cli -regtest stop


THEN FOLLOW THE REAL NETWORK

Keep 25 GB of disk free, and leave the node on: the whole chain, about 800 GB, comes through your connection once.

    {here}bitcoin2050d

This says where it is, and Ctrl-C stops it:

    {here}bitcoin2050-cli -getinfo

What it writes is in {data_folder}. The guide: https://github.com/bitcoin-2050/docs/tree/main/guide/node


{on_this_system}


THE PROGRAMS

    bitcoin2050d         the node
    bitcoin2050-cli      ask it something from the command line
    bitcoin2050-wallet   work on a wallet file while the node is stopped
    bitcoin2050-tx       make or change a transaction by hand
    bitcoin2050-util     small tools that need no node
    bitcoin2050-node     the node for programs that talk to it over a socket
    bitcoin2050          starts any of the others: {here}bitcoin2050 help

Keep them in one folder: the last one looks for the others beside it.


IS IT THE RIGHT FILE?

The archive is {archive}. Its SHA-256 is in the file SHA256SUMS of the release, at https://github.com/bitcoin-2050/node/releases/tag/v{version}. Compute that of yours, before you unpack it, and compare:

    {sum_command} {archive}

GitHub built it, and signed where it comes from. With its command-line tool:

    gh attestation verify {archive} --repo bitcoin-2050/node

What GitHub signed names the commit whose scripts built the archive, which may come after the tag. The commit of the source is the one below.


LICENSE

Copyright 2026 Mounir R'Quiba. AGPL-3.0 or later: the file LICENSE. The source of these programs is at https://github.com/bitcoin-2050/node/tree/v{version}, commit {commit}. The licenses of the libraries inside are in THIRD-PARTY-LICENSES.txt and RUST-LICENSES.html.
