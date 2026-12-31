//! The bans, their ends and their file, in the five families.

use super::*;

const NOW: i64 = 1_800_000_000;
const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

/// A directory of the test's own, gone with it.
struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new(name: &str) -> TestDirectory {
        let path =
            crate::test_folders::own_folder().join(format!("node-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        TestDirectory { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        // What stays of a failed test is of use to whoever reads it.
        if !std::thread::panicking() {
            std::fs::remove_dir_all(&self.path).unwrap();
        }
    }
}

fn net(text: &str) -> BannedNet {
    BannedNet::parse(text).unwrap()
}

fn host(text: &str) -> PeerHost {
    match text.parse::<OnionAddress>() {
        Ok(onion_address) => PeerHost::Onion(onion_address),
        Err(_) => PeerHost::Internet(text.parse().unwrap()),
    }
}

fn for_an_hour() -> Ban {
    Ban {
        created_at: NOW,
        until: NOW + 3_600,
    }
}

/// The operator finds the file from the first start on, and nobody in it.
#[test]
fn passing_a_list_that_is_not_there_is_made() {
    let directory = TestDirectory::new("bans-made");

    let mut list = BanList::read_from(&directory.path, NOW);

    assert_eq!(list.bans_at(NOW), []);
    let written = std::fs::read(directory.path.join(BAN_LIST_FILE_NAME)).unwrap();
    assert_eq!(bans_of(&written), Some(BTreeMap::new()));
}

/// A file that does not read may still be mended by hand: it is left as it is.
#[test]
fn neutral_a_file_that_does_not_read_is_left_as_it_is() {
    let directory = TestDirectory::new("bans-damaged");
    let file = directory.path.join(BAN_LIST_FILE_NAME);
    std::fs::write(&file, b"no list").unwrap();

    let mut list = BanList::read_from(&directory.path, NOW);

    assert_eq!(list.bans_at(NOW), []);
    assert_eq!(std::fs::read(&file).unwrap(), b"no list");
}

#[test]
fn passing_an_address_a_subnet_and_an_onion_service_are_banned() {
    let mut list = BanList::default();
    for text in ["8.8.8.8", "9.9.0.0/16", "2001:db8::/32", ONION] {
        list.add(net(text), for_an_hour());
    }

    for banned in ["8.8.8.8", "9.9.1.2", "2001:db8::7", ONION, "::ffff:8.8.8.8"] {
        assert!(list.is_banned(host(banned), NOW), "{banned}");
    }
    for free in ["8.8.8.9", "9.10.0.1", "2001:db9::7"] {
        assert!(!list.is_banned(host(free), NOW), "{free}");
    }
}

/// A ban of a range holds for its addresses on CJDNS too.
#[test]
fn derived_an_address_of_cjdns_is_banned_as_it_is_written() {
    let there = host("fc32:17ea::1").read_with_cjdns();

    assert!(net("fc32::/16").contains(there));
    assert!(net("fc32:17ea::1").contains(there));
    assert!(!net("fc33::/16").contains(there));
    assert!(!net(ONION).contains(there));
}

/// Two ways to write a subnet are one ban, shown under its first address.
#[test]
fn derived_a_subnet_is_known_by_its_first_address() {
    assert_eq!(net("10.1.2.3/255.255.0.0"), net("10.1.0.0/16"));
    assert_eq!(net("10.1.2.3/16").to_string(), "10.1.0.0/16");
    assert_eq!(net("10.1.2.3").to_string(), "10.1.2.3/32");
    assert_eq!(net("2001:db8:1::1/32").to_string(), "2001:db8::/32");
    assert_eq!(net("1.2.3.4/0").to_string(), "0.0.0.0/0");
    assert_eq!(net(ONION).to_string(), ONION);
}

#[test]
fn breaking_what_is_no_address_is_not_banned() {
    for text in [
        "",
        "localhost",
        "1.2.3",
        "1.2.3.4:8333",
        "1.2.3.4/33",
        "1.2.3.4/255.0.255.0",
        "::1/129",
        "nobody.onion",
    ] {
        assert_eq!(BannedNet::parse(text), None, "{text}");
    }
}

/// A ban ends by itself; one that is shorter than the one in place changes nothing.
#[test]
fn neutral_a_ban_lasts_as_long_as_it_was_said_to() {
    let mut list = BanList::default();
    list.add(net("8.8.8.8"), for_an_hour());
    let shorter = Ban {
        created_at: NOW,
        until: NOW + 60,
    };
    list.add(net("8.8.8.8"), shorter);

    assert!(list.is_banned(host("8.8.8.8"), NOW + 3_599));
    assert!(!list.is_banned(host("8.8.8.8"), NOW + 3_600));
    assert_eq!(list.bans_at(NOW + 3_600).len(), 1);
    assert_eq!(list.bans_at(NOW + 3_601), []);
}

/// Written at each change, the bans are there for the next start, those ended left out.
#[test]
fn inverse_the_bans_written_are_read_back() {
    let directory = TestDirectory::new("ban-list");
    let mut list = BanList::read_from(&directory.path, NOW);
    list.add(net("8.8.8.8"), for_an_hour());
    list.add(net(ONION), for_an_hour());
    list.add(net("9.9.9.9"), for_an_hour());
    list.remove(&net("9.9.9.9"));

    let mut read_back = BanList::read_from(&directory.path, NOW);
    let mut an_hour_later = BanList::read_from(&directory.path, NOW + 3_601);

    let expected = vec![(net("8.8.8.8"), for_an_hour()), (net(ONION), for_an_hour())];
    assert_eq!(read_back.bans_at(NOW), expected);
    assert_eq!(an_hour_later.bans_at(NOW + 3_601), []);
}

/// A damaged file does not stop the node; an entry that does not read leaves the others.
#[test]
fn breaking_a_file_that_does_not_read_leaves_what_does() {
    let directory = TestDirectory::new("ban-list-damaged");
    let file = directory.path.join(BAN_LIST_FILE_NAME);
    std::fs::write(&file, "{").unwrap();
    assert_eq!(BanList::read_from(&directory.path, NOW).bans_at(NOW), []);

    let entry = |address: &str| {
        let until = NOW + 3_600;
        json!({"version": 1, "ban_created": NOW, "banned_until": until, "address": address})
    };
    let contents = json!({"banned_nets": [entry("not an address"), entry("8.8.8.8/32")]});
    std::fs::write(&file, contents.to_string()).unwrap();

    let mut list = BanList::read_from(&directory.path, NOW);

    assert_eq!(list.bans_at(NOW), [(net("8.8.8.8"), for_an_hour())]);
}

/// The list that nodes check themselves against: an address that does not read and a version that nobody knows are left out, one by one.
#[test]
fn breaking_an_entry_of_another_version_or_without_an_address_is_left_out() {
    let known = r#"{ "banned_nets": [
        { "version": 1, "ban_created": 0, "banned_until": 778, "address": "aaaaaaaaa" },
        { "version": 2, "ban_created": 0, "banned_until": 778, "address": "bbbbbbbbb" },
        { "version": 2, "ban_created": 0, "banned_until": 778, "address": "2.0.0.0/8" },
        { "ban_created": 0, "banned_until": 778, "address": "3.0.0.0/8" },
        { "version": 1, "ban_created": 0, "banned_until": 778, "address": "1.0.0.0/8" }
    ] }"#;
    let bans = bans_of(known.as_bytes()).unwrap();
    let kept: Vec<String> = bans.keys().map(ToString::to_string).collect();
    assert_eq!(kept, ["1.0.0.0/8"]);
}
