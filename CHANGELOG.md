# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.1

Corrections alone. It goes on with the settings, the data and the wallets of 1.0.0, and 1.0.0 can take the data and the wallets back.

### Settings

- A `bitcoin.conf` in UTF-8 that begins with a mark, as some editors of Windows write it, no longer loses its first setting. The node started without it, even where it was `proxy`.
- A comment in another encoding than UTF-8 no longer keeps the node from starting. The value of a setting in another encoding is refused, and the node says on which line.
- A file in UTF-16 is refused with a message that says what to do.

### Peers and payments

- A payment given to the node just after a peer connected is told to this peer too. It waited ten minutes or more before.
- `getpeerinfo` no longer shows the version 0 for a peer that has just connected.
- While the node gets the headers of the chain, it no longer leaves a peer that is late when another one can give the rest.
- Commands that read the mempool one after the other, without a break, no longer hold back the blocks and the payments that come in, for seconds sometimes.

### RPC and REST

- While strangers open connections by the hundred and never close them, your own calls are answered sooner, and are no longer cut.
- A program that opens its connection, then takes its time to ask, gets its answer. From sixteen open connections on, it was closed after a tenth of a second.
- Programs that give no password, as those of REST, have sixteen places of their own, or as many as `-rpcmaxconnections` says, and thirty seconds to read a long answer when others wait.
- A call that finds no place for thirty seconds gets the status 503, and was not begun. Its connection was closed without a word before.
- With `-ipcbind`, a program that leaves its socket leaves no waiting call behind it. One could still begin in the instant that followed.
- `getrawaddrman` says who told the node of each address: `source`, `source_network`, and `source_mapped_as` with `-asmap`. The node keeps it in a new file, `address-sources.tsv`.
- `createrawtransaction` refuses `data` given twice as such, also when the second one is not hexadecimal.
- `joinpsbts` keeps the highest version of the transactions that it joins, also from 2147483648 on.

## 1.0.0

First version. A Bitcoin node: it checks the blocks itself, follows the network, keeps your wallets and serves miners, with the commands and the options that wallets, explorers and mining software already know.

[Programs](#programs) · [The chain](#the-chain) · [Storage](#storage) · [Indexes](#indexes) · [Network](#network) · [Mempool and fees](#mempool-and-fees) · [Wallets](#wallets) · [Transactions and keys](#transactions-and-keys) · [Mining](#mining) · [RPC, REST and ZMQ](#rpc-rest-and-zmq) · [Your own chain](#your-own-chain) · [For tests](#for-tests) · [Limits](#limits)

### Programs

- Run the node on Linux, macOS or Windows, in the terminal or in the background: `bitcoin2050d`, `-daemon`, `-daemonwait`, `-pid`.
- Read the options from `bitcoin.conf` and from other files: `-conf`, `-includeconf`, `-allowignoredconf`.
- List every option with what it does, or tell the version: `-help`, `-version`.
- Choose what the log follows, also while the node runs: `-debug`, `-debugexclude`, `-loglevel`, `logging`.
- Choose where the log goes, and how large it gets: `-debuglogfile`, `-printtoconsole`, `-shrinkdebugfile`, `-logratelimit`.
- Choose what each line of the log says: `-logtimestamps`, `-logtimemicros`, `-logthreadnames`, `-logsourcelocations`, `-loglevelalways`, `-logips`.
- Ask the node something from the command line, for a wallet that you name: `bitcoin2050-cli`, `-rpcwallet`, `-named`, `-rpcid`.
- See the node, its peers or the addresses it knows on one screen: `-getinfo`, `-netinfo`, `-addrinfo`, `-color`.
- Say where the node is, and wait for it: `-rpcconnect`, `-ipcconnect`, `-rpcwait`, `-rpcwaittimeout`, `-rpcclienttimeout`.
- Give a password without leaving it in the history of the shell: `-stdin`, `-stdinrpcpass`, `-stdinwalletpassphrase`.
- Work on a wallet file while the node is stopped: `bitcoin2050-wallet`, with `info`, `create`, `dump`, `createfromdump` and `-dumpfile`.
- Make or change a transaction by hand, without a node: `bitcoin2050-tx`, `-create`, `-json`, `-txid`.
- Choose its inputs and its outputs: `in`, `delin`, `outaddr`, `outpubkey`, `outmultisig`, `outscript`, `outdata`, `delout`.
- Set its version, its lock time and whether it may be replaced, then sign it: `nversion`, `locktime`, `replaceable`, `sign`, `set`, `load`.
- Find the number that makes a header a block, or read what is known of a chain: `bitcoin2050-util`, `grind`, `getchainparams`.
- Start any of these programs by one name: `bitcoin2050 node`, `bitcoin2050 rpc`, `bitcoin2050 wallet`, `bitcoin2050 tx`, `bitcoin2050 util`.
- Run the node as a process that another one starts and talks to over a socket: `bitcoin2050-node`.

### The chain

- Download the blocks from other nodes and check them, on the main network or a test one: `-chain`, `-testnet`, `-testnet4`, `-signet`, `-regtest`.
- Run the scripts of every old block, or skip them under one whose history is known to be valid: `-assumevalid`.
- Set the least work that a valid chain must have: `-minimumchainwork`.
- Start from a snapshot of the coins, and have the history behind it checked in the background: `-snapshot`, `loadtxoutset`, `getchainstates`.
- Write such a snapshot, of the last block or of an earlier one: `dumptxoutset`.
- Check the history under a snapshot with hints (SwiftSync), and in the ordered way if that fails: `-swiftsynchints`, `-swiftsyncserver`, `-swiftsyncownrecords`.
- Know where the node is in the chain: `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getdifficulty`, `getchaintips`.
- Follow the changes of the rules and count the transactions of the chain: `getdeploymentinfo`, `getchaintxstats`.
- Read a block, its header, its statistics, or where it is kept: `getblock`, `getblockhash`, `getblockheader`, `getblockstats`, `getblockplace`.
- Wait for the next block, for a given one or for a height: `waitfornewblock`, `waitforblock`, `waitforblockheight`.
- Look up a coin, count them all, or find those of a descriptor: `gettxout`, `gettxoutsetinfo`, `scantxoutset`.
- Find what descriptors received and spent in some blocks: `getdescriptoractivity`.
- Prove that a block holds a transaction, and check such a proof: `gettxoutproof`, `verifytxoutproof`.
- Prefer a block to another, refuse one, or take the refusal back: `preciousblock`, `invalidateblock`, `reconsiderblock`.
- Check the last blocks again, at the start or when you ask: `-checkblocks`, `-checklevel`, `verifychain`.
- Choose how many threads check the blocks, and how many read their coins: `-par`, `-prevoutfetchthreads`.
- Take blocks from a file: `-loadblock`.
- Make the coins and the indexes again from the blocks of the node: `-reindex`; the coins alone, if it keeps every block: `-reindex-chainstate`.
- Stop by itself at a height, or once the blocks on the disk are in the chain: `-stopatheight`, `-stopafterblockimport`.
- Synchronize up to one block, or follow the chain for some minutes, then exit: `-tip-height`, `-tip-hash`, `-follow-minutes`.

### Storage

- Keep the recent blocks alone, the default on the main network, or the whole chain, or delete up to a height: `-prune`, `pruneblockchain`.
- Get back from a peer a block that was deleted, and limit the disk that these take: `-fetcholdblocks`, `-oldblockspace`, `getblockfrompeer`.
- Keep some of the old blocks too, by classes, taken from full nodes that you name: `-archiveclasses`, `-archivebudget`, `-archivesource`.
- Look from time to time at the classes kept by the nodes that you name, and fetch what is missing: `-archivepeer`, `-archiveroundseconds`, `-archiveroundblocks`.
- Choose where the data goes, and put the blocks or the coins elsewhere: `-datadir`, `-blocksdir`, `-state-file`.
- Keep the coins on the disk or in memory, and choose the size of their cache: `-utxo-state`, `-dbcache`, `-dbbatchsize`.
- Choose how often the coins are written, and put their files together at the start: `-state-write-minutes`, `-forcecompactdb`.
- Write the blocks in a compact form or as they are, masked with a key or not: `-block-encoding`, `-blocksxor`.

### Indexes

- Find any transaction by its identifier: `-txindex` on a node that keeps every block, or `-addressindex`.
- Know what an address received and spent, in all or in one block: `-addressindex`, `getaddressbalance`, `getaddresshistory`, `getaddresstransactions`.
- Have that index on a node that deletes its old blocks too, if it is there from the first start: `-addressindex`.
- Know in which blocks a transaction may be, with the same index: `gettransactionheights`.
- Find which transaction spends an output, among those that wait, or in the chain when the node keeps it all: `gettxspendingprevout`, `-txospenderindex`.
- Keep a filter of each block, and find the blocks that concern a descriptor: `-blockfilterindex`, `getblockfilter`, `scanblocks`.
- Keep the statistics of the coins after each block: `-coinstatsindex`.
- Know how far each index is: `getindexinfo`.

### Network

- Listen to other nodes, and open the port on the router: `-listen`, `-bind`, `-port`, `-natpmp`.
- Find your own address, give it, and choose whether peers are told of it: `-discover`, `-externalip`, `-advertise-address`.
- Choose the peers yourself: `-connect`, `-addnode`, `addnode`, `getaddednodeinfo`, `disconnectnode`.
- Choose how the first peers are found: `-seednode`, `-dnsseed`, `-forcednsseed`, `-fixedseeds`, `-dns`.
- Go through a SOCKS5 proxy, with another path of Tor for each connection: `-proxy`, `-proxyrandomize`, `-onion`.
- Be reached at an onion address, asked of the Tor of the machine: `-listenonion`, `-torcontrol`, `-torpassword`.
- Call and be called over I2P and CJDNS: `-i2psam`, `-i2pacceptincoming`, `-cjdnsreachable`.
- Have the node pick its peers on the networks that you choose alone; those that you name are called all the same: `-onlynet`.
- Leave the network, and come back: `-networkactive`, `setnetworkactive`.
- Encrypt the connections with the peers that know how (BIP324), which is the default: `-v2transport`.
- Choose how many peers, and how many of those that call may ask for payments: `-maxconnections`, `-outboundpeers`, `-inboundrelaypercent`.
- Limit how long a peer is waited for, and the memory it takes: `-timeout`, `-peertimeout`, `-maxreceivebuffer`, `-maxsendbuffer`.
- Limit what is sent in a day, and count what passes: `-maxuploadtarget`, `getnettotals`.
- Give rights to some peers by their address: `-whitelist`, `-whitebind`, `-whitelistrelay`, `-whitelistforcerelay`.
- Ban an address or a range of them, for a time, and take it back: `setban`, `listbanned`, `clearbanned`, `-bantime`.
- See the peers and the state of the network, and measure how fast each peer answers: `getpeerinfo`, `getconnectioncount`, `getnetworkinfo`, `ping`.
- See the addresses of other nodes that the node knows: `getnodeaddresses`, `getaddrmaninfo`, `getrawaddrman`.
- Spread the peers over the networks of the Internet, with a map of them that you give: `-asmap`.
- Serve light wallets, with the filters of blocks (BIP157) or with theirs (BIP37): `-peerblockfilters` with `-blockfilterindex`, `-peerbloomfilters`.
- Relay new blocks in their compact form (BIP152), and see with which peers: `getcompactrelayinfo`, `-blockreconstructionextratxn`.
- Tell the peers that payments may be reconciled (BIP330), its first step alone: `-txreconciliation`.
- Add a comment to the name that the node gives: `-uacomment`.
- Keep each message exchanged with a peer on the disk, to study the protocol: `-capturemessages`.

### Mempool and fees

- Send a transaction or a package, or ask first whether it would be taken: `sendrawtransaction`, `submitpackage`, `testmempoolaccept`.
- Have `sendrawtransaction` hide where a payment comes from, through Tor or I2P: `-privatebroadcast`, `getprivatebroadcastinfo`, `abortprivatebroadcast`.
- See what waits for a block, and what waits for a payment not known yet: `getmempoolinfo`, `getrawmempool`, `getmempoolentry`, `getorphantxs`.
- See what a waiting transaction depends on, and what depends on it: `getmempoolancestors`, `getmempooldescendants`, `getmempoolcluster`.
- See what the mempool pays, group after group, as a miner would take it: `getmempoolfeeratediagram`.
- Keep the mempool from one run to the next, in a file: `-persistmempool`, `-persistmempoolv1`, `savemempool`, `importmempool`.
- Limit how much waits, and for how long: `-maxmempool`, `-mempoolexpiry`, `-limitclustercount`, `-limitclustersize`.
- Choose the least that a payment pays, what it adds to replace another, and what is dust: `-minrelaytxfee`, `-incrementalrelayfee`, `-dustrelayfee`.
- Choose which forms of payments are relayed, and what a signature counts for: `-datacarrier`, `-datacarriersize`, `-permitbaremultisig`, `-bytespersigop`.
- Take blocks alone, and payments of no peer but those that you let relay: `-blocksonly`.
- Choose how fast payments are announced, and the memory for scripts already checked: `-txsendrate`, `-maxsigcachesize`.
- Estimate the fee for a payment to be confirmed within some blocks: `estimatesmartfee`, `estimaterawfee`.

### Wallets

- Make wallets, open and close them, several at once: `createwallet`, `loadwallet`, `unloadwallet`, `listwallets`, `listwalletdir`.
- Choose the wallets opened at the start, and where they are, or have none: `-wallet`, `-walletdir`, `-settings`, `-disablewallet`.
- Put a password on a wallet, open it for some seconds, close it: `encryptwallet`, `walletpassphrase`, `walletlock`, `walletpassphrasechange`.
- Back up a wallet, restore it, or write a copy that sees the payments and cannot spend: `backupwallet`, `restorewallet`, `exportwatchonlywallet`.
- Turn a wallet of the older kind into one of descriptors: `migratewallet`.
- Get new addresses, of the type that you choose: `getnewaddress`, `getrawchangeaddress`, `getaddressinfo`, `-addresstype`, `-changetype`.
- Make addresses beforehand: `keypoolrefill`, `-keypool`.
- Give names to addresses: `setlabel`, `listlabels`, `getaddressesbylabel`.
- Import descriptors, with miniscript, taproot or MuSig2 too, and list them: `importdescriptors`, `listdescriptors`.
- Add to a wallet a kind of address that it does not have yet: `createwalletdescriptor`.
- List the keys that the others come from, add one, or derive one: `gethdkeys`, `addhdkey`, `derivehdkey`.
- Know what a wallet holds and what it is: `getbalance`, `getbalances`, `getwalletinfo`.
- List the coins, and keep some aside: `listunspent`, `lockunspent`, `listlockunspent`.
- Know what each address or label received: `getreceivedbyaddress`, `getreceivedbylabel`, `listreceivedbyaddress`, `listreceivedbylabel`.
- See which addresses of a wallet were already shown to belong together: `listaddressgroupings`.
- List the payments of a wallet, or read one: `listtransactions`, `listsinceblock`, `gettransaction`.
- Give up a payment that no block has, or see what a wallet would gain or lose by some: `abandontransaction`, `simulaterawtransaction`.
- Pay one address or several, or send all that there is: `sendtoaddress`, `sendmany`, `send`, `sendall`.
- Say that a payment may be replaced, and raise its fee while it waits: `bumpfee`, `psbtbumpfee`, `-walletrbf`.
- Fund and sign what you make by hand: `fundrawtransaction`, `signrawtransactionwithwallet`, `walletcreatefundedpsbt`, `walletprocesspsbt`.
- Sign with a hardware wallet through its program, and show an address on it: `-signer`, `enumeratesigners`, `walletdisplayaddress`.
- Sign a text with the key of an address: `signmessage`.
- Read the chain again for a wallet, or stop doing so: `rescanblockchain`, `abortrescan`.
- Add a payment without reading the chain, `importprunedfunds`, or take it out with `-deprecatedrpc=removeprunedfunds`: `removeprunedfunds`.
- Choose the fees that the wallets pay: `-txconfirmtarget`, `-fallbackfee`, `-mintxfee`, `-maxtxfee`, `-discardfee`, `-consolidatefeerate`.
- Spend the coins of an address together, for privacy: `-avoidpartialspends`, `-maxapsfee`, `setwalletflag`.
- Choose what the wallets may spend before it is confirmed: `-spendzeroconfchange`, `-limitancestorcount`, `-limitdescendantcount`.
- Refuse a payment that would follow too many others that wait, or keep each one here: `-walletrejectlongchains`, `-walletbroadcast`.
- The wallet file of another node is not opened, save by `migratewallet`: `bitcoin2050-wallet createfromdump` takes the dump of one with descriptors.

### Transactions and keys

- Read a transaction, by its identifier or from its bytes, or a script: `getrawtransaction`, `decoderawtransaction`, `decodescript`.
- Make a transaction, sign it with keys that you give, and join signatures: `createrawtransaction`, `signrawtransactionwithkey`, `combinerawtransaction`.
- Make a PSBT, read it, and learn what it still needs: `createpsbt`, `converttopsbt`, `decodepsbt`, `analyzepsbt`.
- Fill in a PSBT, sign it, put several together and finish: `utxoupdatepsbt`, `descriptorprocesspsbt`, `combinepsbt`, `joinpsbts`, `finalizepsbt`.
- Check an address or a descriptor, and get the addresses of a descriptor: `validateaddress`, `getdescriptorinfo`, `deriveaddresses`.
- Make an address whose coins some of several keys have to sign for: `createmultisig`.
- Sign a text with a private key, and check that the owner of an address signed one: `signmessagewithprivkey`, `verifymessage`.

### Mining

- Ask for a block to work on, whole or with the branch of its coinbase alone, and have one judged: `getblocktemplate`, `getworktransactions`.
- Be told of a new block to mine on as soon as its header is good, with what an empty block on it needs: `waitforminingtip`.
- Give the block that you found, or a header: `submitblock`, `submitheader`.
- Know the state of mining and the power of the network: `getmininginfo`, `getnetworkhashps`.
- Have a transaction count for more or for less in the blocks: `prioritisetransaction`, `getprioritisedtransactions`.
- Choose what a block may weigh, and the least that its payments pay: `-blockmaxweight`, `-blockreservedweight`, `-blockmintxfee`.
- Leave the youngest payments to the next block, and log what each one pays: `-blockminpaymentage`, `-printpriority`.
- Serve mining software through a Unix socket, without a password: `-ipcbind`.
- Make blocks at once on regtest: `generatetoaddress`, `generatetodescriptor`, `generateblock`, or `bitcoin2050-cli -generate`.

### RPC, REST and ZMQ

- Answer JSON-RPC calls, alone or in batches: `-server`, `-rpcport`, `-rpcbind`, `-rpcallowip`.
- Let programs in with a cookie, a password or its hash: `-rpccookiefile`, `-rpccookieperms`, `-rpcuser`, `-rpcpassword`, `-rpcauth`.
- Limit a user to some commands: `-rpcwhitelist`, `-rpcwhitelistdefault`.
- Limit the calls at once, and how long a silent client stays: `-rpcthreads`, `-rpcworkqueue`, `-rpcmaxconnections`, `-rpcservertimeout`.
- Keep a command that is on its way out: `-deprecatedrpc`.
- List the commands, or have them all described for a program: `help`, `getopenrpcinfo`, `rpc.discover`.
- Know for how long the node has run and which calls run now, and stop it: `uptime`, `getrpcinfo`, `stop`.
- Turn on REST, which answers without a password, in JSON, in hexadecimal or in bytes, though not each path in all three: `-rest`.
- Read blocks over REST: `/rest/block`, `/rest/block/notxdetails`, `/rest/blockpart`, `/rest/headers`, `/rest/blockhashbyheight`, `/rest/spenttxouts`.
- Read transactions, coins and the state of the chain over REST: `/rest/tx`, `/rest/getutxos`, `/rest/mempool`, `/rest/chaininfo`, `/rest/deploymentinfo`.
- Read the filters of blocks over REST: `/rest/blockfilter`, `/rest/blockfilterheaders`.
- Be told of blocks and transactions over ZMQ: `-zmqpubhashblock`, `-zmqpubhashtx`, `-zmqpubrawblock`, `-zmqpubrawtx`, `-zmqpubsequence`.
- See what is published over ZMQ, and to where: `getzmqnotifications`.
- Limit what waits for a late subscriber: `-zmqpubhashblockhwm`, `-zmqpubhashtxhwm`, `-zmqpubrawblockhwm`, `-zmqpubrawtxhwm`, `-zmqpubsequencehwm`.
- Run a command of yours when something happens: `-blocknotify`, `-walletnotify`, `-alertnotify`, `-startupnotify`, `-shutdownnotify`.
- Give the measures of the node to a program that watches it, in the format of Prometheus: `-metricsbind`.

### Your own chain

- Make a chain of your own, which starts at its first block and whose coins are worth nothing: `bitcoin2050-util newchain`.
- Choose its first difficulty, its pace and its reward: `-secondsbetweenblocks`, `-blocksbetweenadjustments`, `-firstbits`, `-reward`, `-blocksbetweenhalvings`.
- Choose what its first block says, its ports, its addresses and its file: `-genesismessage`, `-port`, `-rpcport`, `-addressstart`, `-output`.
- Follow the chain that such a file describes, on each of its nodes: `-chainfile`.
- Follow a signet of your own: `-signetchallenge`, `-signetseednode`.

### For tests

- Give the node another time, or run now what it planned for later: `setmocktime`, `-mocktime`, `mockscheduler`.
- Connect to a peer in a chosen way, add an address, or send any message: `addconnection`, `addpeeraddress`, `sendmsgtopeer`.
- Send back what was given, or wait until the node has told all that it had to: `echo`, `echojson`, `echoipc`, `syncwithvalidationinterfacequeue`.
- Choose the rules of a test chain, when they start and the version of its blocks: `-testactivationheight`, `-vbparams`, `-test`, `-blockversion`.
- Take unusual payments, or old estimates of fees, on a test chain: `-acceptnonstdtxn`, `-acceptstalefeeestimates`.
- Have the node check itself as it runs: `-checkblockindex`, `-checkmempool`, `-checkaddrman`, `-rpcdoccheck`.
- Make the disk, the age of the last block or a crash part of a test: `-fastprune`, `-maxtipage`, `-dbcrashratio`, `-unsafesqlitesync`.
- Use another snapshot or a smaller unit of old blocks on regtest: `-regtest-snapshot-anchor`, `-archiveunitblocks`.

### Limits

- There is no window: the options of one are read and change nothing, `-choosedatadir`, `-lang`, `-min`, `-resetguisettings`, `-splash`, `-uiplatform`.
- Four other options are read and change nothing: `-checkpoints`, `-limitancestorsize`, `-limitdescendantsize`, `-walletcrosschain`.
- No map of the networks of the Internet comes with the node: `exportasmap` has none to write, and says so.
- `generate` makes no block: it says what took its place.
- `getmemoryinfo` counts zero everywhere: the node asks the system to lock no memory.
- On Windows, there is no Unix socket to ask the node by: `bitcoin2050-cli -ipcconnect` is refused.
- On Windows, `-daemon`, `-daemonwait` and `-ipcbind` keep the node from starting, and ZMQ takes no address that begins with `unix:`.
- Rust 1.100 or later and a C compiler, on Linux, macOS and Windows.
