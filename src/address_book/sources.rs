//! Who told the node of each address: what `getrawaddrman` shows.
//!
//! They are kept in a file of their own, in plain text, beside the peers file: an earlier version of the node refuses a peers file that holds more than it
//! knows, and goes on without looking at this one.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin2050_utxo_store::held_files;
use sha2::{Digest as _, Sha256};

use super::{AddressBook, AdmissionOutcome, MAX_CANDIDATE_ADDRESSES};
use crate::base32;
use crate::dns_seeds::{SeedAnswer, service_filtered_name};
use crate::peer_endpoint::{PeerEndpoint, PeerHost, PeerNetwork};
use crate::system_files::{none_if_absent, replace_file};

/// The file, beside the peers file.
const FILE_NAME: &str = "address-sources.tsv";
const FIRST_LINE: &str = "# address\twho told of it";
/// More than a line of the two longest addresses takes, for each address of a full book: a longer file is not one of ours.
const MOST_FILE_BYTES: u64 = MAX_CANDIDATE_ADDRESSES as u64 * 160;
/// The bytes of a hash that stand for a name.
const NAME_HASH_BYTES: usize = 10;
/// The end of the text of a name.
const NAME_SUFFIX: &str = ".internal";
/// The network of a name, in an answer.
const NETWORK_OF_NAMES: &str = "internal";

/// Who told of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressSource {
    /// A node.
    Host(PeerHost),
    /// A name that has no address of its own, as a DNS seed: the first bytes of its SHA-256, as other nodes write it.
    Name([u8; NAME_HASH_BYTES]),
}

impl AddressSource {
    #[must_use]
    pub fn of_name(name: &str) -> AddressSource {
        let hash = Sha256::digest(name.as_bytes());
        let mut first_bytes = [0; NAME_HASH_BYTES];
        for (kept, byte) in first_bytes.iter_mut().zip(hash) {
            *kept = byte;
        }
        AddressSource::Name(first_bytes)
    }

    /// The network that an operator is told it is on.
    #[must_use]
    pub fn shown_network_name(&self) -> &'static str {
        match self {
            AddressSource::Host(host) => host.shown_network_name(),
            AddressSource::Name(_) => NETWORK_OF_NAMES,
        }
    }

    /// Its address, when it has one.
    #[must_use]
    pub const fn host(&self) -> Option<PeerHost> {
        match self {
            AddressSource::Host(host) => Some(*host),
            AddressSource::Name(_) => None,
        }
    }
}

impl fmt::Display for AddressSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressSource::Host(host) => write!(formatter, "{host}"),
            AddressSource::Name(first_bytes) => {
                write!(formatter, "{}{NAME_SUFFIX}", base32::encode(first_bytes))
            }
        }
    }
}

/// The text is that of no address nor name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSource;

impl FromStr for AddressSource {
    type Err = NoSource;

    fn from_str(text: &str) -> Result<AddressSource, NoSource> {
        if let Some(letters) = text.strip_suffix(NAME_SUFFIX) {
            let first_bytes = base32::decode(letters).map_err(|_| NoSource)?;
            return Ok(AddressSource::Name(first_bytes));
        }
        PeerHost::of_text(text)
            .map(AddressSource::Host)
            .ok_or(NoSource)
    }
}

/// Where a node keeps them, its peers file in `directory`.
#[must_use]
pub fn sources_file_in(directory: &Path) -> PathBuf {
    directory.join(FILE_NAME)
}

impl AddressBook {
    /// `source` told of `address`, a stranger's that the book just took. The first who told stays.
    pub fn note_source(&mut self, address: PeerEndpoint, source: AddressSource) {
        if let Some(record) = self.records.get_mut(&address) {
            record.source.get_or_insert(source);
        }
    }

    /// Takes the addresses that a DNS seed answered; how many are new.
    pub(crate) fn take_answer_of_a_seed(&mut self, answer: &SeedAnswer) -> usize {
        // Other nodes name the seed as they ask it first, whatever it answers to.
        let source = AddressSource::of_name(&service_filtered_name(answer.seed));
        let mut added_count = 0_usize;
        for address in &answer.addresses {
            if self.add_seed_address(*address) == AdmissionOutcome::Added {
                self.note_source((*address).into(), source);
                added_count = added_count.saturating_add(1);
            }
        }
        added_count
    }

    /// Who told of `address`, if the book knows; an address whose teller it does not know counts as told by itself.
    #[must_use]
    pub fn source_of(&self, address: &PeerEndpoint) -> AddressSource {
        let noted = self.records.get(address).and_then(|record| record.source);
        noted.unwrap_or(AddressSource::Host(address.host()))
    }

    /// Takes those of the file at `path`, for the addresses the book has; none when there is no file. A line that does not read is left aside, and told.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn read_sources_from(&mut self, path: &Path) -> io::Result<()> {
        let file = match held_files::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut text = Vec::new();
        file.take(MOST_FILE_BYTES).read_to_end(&mut text)?;
        let unread_count = self.take_sources_of(&String::from_utf8_lossy(&text));
        if unread_count > 0 {
            crate::log_warning!(
                "{unread_count} lines of {} do not read, and are left aside",
                path.display()
            );
        }
        Ok(())
    }

    /// Takes the sources of `text`; how many of its lines do not read.
    fn take_sources_of(&mut self, text: &str) -> usize {
        let mut unread_count = 0_usize;
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            match source_of_line(line) {
                Some((address, source)) => self.note_source_read(address, source),
                None => unread_count = unread_count.saturating_add(1),
            }
        }
        unread_count
    }

    /// An address of CJDNS is written as one of IPv6, and stays one for a node that is not on that network.
    fn note_source_read(&mut self, address: PeerEndpoint, source: AddressSource) {
        if !self.candidates.reachable().contains(PeerNetwork::Cjdns) {
            self.note_source(address, source);
            return;
        }
        let source = match source {
            AddressSource::Host(host) => AddressSource::Host(host.read_with_cjdns()),
            AddressSource::Name(_) => source,
        };
        self.note_source(address.read_with_cjdns(), source);
    }

    /// Writes them at `path`, whole or not at all. A node that was told of nothing writes none.
    ///
    /// # Errors
    ///
    /// The file system's: the file is then as it was.
    pub fn write_sources_to(&self, path: &Path) -> io::Result<()> {
        let mut lines = vec![FIRST_LINE.to_owned()];
        for address in &self.remembered {
            let noted = self.records.get(address).and_then(|record| record.source);
            lines.extend(noted.map(|source| format!("{address}\t{source}")));
        }
        if lines.len() == 1 {
            // One of an earlier run would tell of addresses that the operator had forgotten.
            return held_files::remove_file(path).or_else(none_if_absent);
        }
        lines.push(String::new());
        replace_file(path, lines.join("\n").as_bytes())
    }
}

fn source_of_line(line: &str) -> Option<(PeerEndpoint, AddressSource)> {
    let (address, source) = line.split_once('\t')?;
    Some((address.parse().ok()?, source.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::message::ServiceFlags;

    use super::*;
    use crate::address::GossipedAddress;
    use crate::clock::seconds_now;
    use crate::peer_endpoint::ReachableNetworks;
    use crate::siphash::SipHashKey;

    const PLACE_KEY: SipHashKey = SipHashKey {
        first_half: 1,
        second_half: 2,
    };

    /// An empty book whose addresses have the same places at every run: none takes that of another.
    fn empty_book() -> AddressBook {
        AddressBook::new().with_place_key(PLACE_KEY)
    }

    fn endpoint(text: &str) -> PeerEndpoint {
        text.parse().unwrap()
    }

    fn told(address: PeerEndpoint) -> GossipedAddress {
        GossipedAddress {
            time_seconds: seconds_now(),
            services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
            address: address.network_address(),
            port: address.port(),
        }
    }

    fn host(text: &str) -> PeerHost {
        PeerHost::of_text(text).unwrap()
    }

    /// Has `teller` tell the book of `address`.
    fn hear(book: &mut AddressBook, address: &str, teller: &str) {
        let outcome = book.add_address_heard_from(&told(endpoint(address)), host(teller));
        assert_eq!(outcome, AdmissionOutcome::Added, "{address}");
    }

    fn file(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-sources-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&directory));
        std::fs::create_dir_all(&directory).unwrap();
        sources_file_in(&directory)
    }

    #[test]
    fn passing_an_address_is_shown_with_the_peer_that_told_of_it() {
        let mut book = empty_book();
        hear(&mut book, "8.8.8.8:8333", "9.9.9.9");

        let source = book.source_of(&endpoint("8.8.8.8:8333"));

        assert_eq!(source.to_string(), "9.9.9.9");
        assert_eq!(source.shown_network_name(), "ipv4");
    }

    /// The seed is named as it is asked first, filter of services included.
    #[test]
    fn passing_an_address_of_a_dns_seed_is_shown_with_its_name() {
        let mut book = empty_book();
        let answer = SeedAnswer {
            seed: "seed.example",
            addresses: vec![
                "8.8.8.8:8333".parse().unwrap(),
                "10.0.0.1:8333".parse().unwrap(),
            ],
            failure: None,
        };

        assert_eq!(book.take_answer_of_a_seed(&answer), 1);

        let source = book.source_of(&endpoint("8.8.8.8:8333"));
        assert_eq!(source, AddressSource::of_name("x9.seed.example"));
    }

    /// The name of a seed as other nodes write it, calculated apart: base32 of the first ten bytes of the SHA-256.
    #[test]
    fn derived_a_name_is_written_as_other_nodes_write_it() {
        let source = AddressSource::of_name("fixedseeds");

        assert_eq!(source.to_string(), "cgd63h25kfci3gdl.internal");
        assert_eq!(source.shown_network_name(), "internal");
        assert_eq!(source.host(), None);
    }

    #[test]
    fn neutral_who_tells_again_is_not_taken_for_the_first() {
        let mut book = empty_book();
        hear(&mut book, "8.8.8.8:8333", "9.9.9.9");

        let again = told(endpoint("8.8.8.8:8333"));
        let outcome = book.add_address_heard_from(&again, host("1.1.1.1"));

        assert_eq!(outcome, AdmissionOutcome::AlreadyKnown);
        let source = book.source_of(&endpoint("8.8.8.8:8333"));
        assert_eq!(source, AddressSource::Host(host("9.9.9.9")));
    }

    #[test]
    fn inverse_what_is_written_reads_back() {
        let path = file("read-back");
        let mut book = empty_book();
        book.reach(ReachableNetworks::all());
        hear(&mut book, "8.8.8.8:8333", "2001:4860:4860::8888");
        hear(&mut book, "[2a01:4f8::1]:8333", "127.0.0.1");
        let seeded = endpoint("8.8.4.4:8333");
        book.add_seed_address(seeded);
        book.note_source(seeded, AddressSource::of_name("x9.seed.example"));
        book.write_sources_to(&path).unwrap();
        let mut next = empty_book();
        next.reach(ReachableNetworks::all());
        for gossiped in book.records_to_remember() {
            next.add_remembered_address(&gossiped);
        }

        next.read_sources_from(&path).unwrap();

        assert_eq!(next.addresses_to_remember().len(), 3);
        for address in book.addresses_to_remember() {
            assert_eq!(
                next.source_of(address),
                book.source_of(address),
                "{address}"
            );
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// The node starts all the same, with the lines that read and the addresses that it has.
    #[test]
    fn breaking_a_line_that_does_not_read_costs_its_address_alone() {
        for damaged in [
            "8.8.8.8:8333",
            "8.8.8.8:8333\tnobody",
            "8.8.8.8:8333\t9.9.9.9\tmore",
            "nowhere\t9.9.9.9",
            "8.8.8.8:8333\tshort.internal",
            "\u{fffd}",
        ] {
            let mut book = empty_book();
            for known in ["8.8.8.8:8333", "8.8.4.4:8333"] {
                book.add_remembered_address(&told(endpoint(known)));
            }

            let text = format!("{damaged}\n8.8.4.4:8333\t9.9.9.9\n1.2.3.4:8333\t9.9.9.9\n");
            let unread_count = book.take_sources_of(&text);

            assert_eq!(unread_count, 1, "{damaged}");
            let itself = book.source_of(&endpoint("8.8.8.8:8333"));
            assert_eq!(itself, AddressSource::Host(host("8.8.8.8")), "{damaged}");
            let read = book.source_of(&endpoint("8.8.4.4:8333"));
            assert_eq!(read, AddressSource::Host(host("9.9.9.9")), "{damaged}");
            assert_eq!(book.addresses_to_remember().len(), 2, "{damaged}");
        }
    }

    /// Nobody told the node of anything: no file is made.
    #[test]
    fn neutral_a_book_without_a_source_writes_nothing() {
        let path = file("nothing");
        let mut book = empty_book();
        book.add_remembered_address(&told(endpoint("8.8.8.8:8333")));

        book.write_sources_to(&path).unwrap();
        book.read_sources_from(&path).unwrap();

        assert!(!path.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// The operator removes `peers.dat` so that the node forgets: what it was told by whom goes too.
    #[test]
    fn inverse_a_book_that_forgot_its_addresses_leaves_no_file_of_them() {
        let path = file("forgotten");
        let mut book = empty_book();
        hear(&mut book, "8.8.8.8:8333", "9.9.9.9");
        book.write_sources_to(&path).unwrap();
        assert!(path.exists());

        empty_book().write_sources_to(&path).unwrap();

        assert!(!path.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
