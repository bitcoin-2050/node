//! The blocks that the node holds already, in a download whose only peer never says a word.

use std::sync::Arc;

use super::tests::{Scene, blocks, blocks_handed_over, hash_of};
use crate::block_download::{
    LONGEST_BATCH_FILLING, OwnBlockReader, OwnBlocks, OwnPlace, PoolDownload,
};
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::storage::NodeStorage;

/// Every block of `blocks` stored in the directory of `scene`, and where.
fn stored(scene: &Scene, blocks: &[Vec<u8>]) -> (OwnBlockReader, Vec<Option<OwnPlace>>) {
    let directory = scene.directory.join("blocks");
    let magic = ChainName::Regtest.block_file_magic();
    let mut storage = NodeStorage::open(&directory, magic).unwrap();
    let mut positions = Vec::new();
    for (height, block_bytes) in (0..).zip(blocks) {
        storage.add_header_of_block(height, block_bytes).unwrap();
        let position = storage.store_block(&hash_of(block_bytes), block_bytes, 1);
        positions.push(Some(OwnPlace::Stored(position.unwrap())));
    }
    storage.flush().unwrap();
    let reader = OwnBlockReader {
        stored: storage.block_reader(),
        imported: Arc::default(),
    };
    (reader, positions)
}

/// The blocks that wait for a peer, among those not handed over yet: asking takes them.
fn positions_to_ask(download: &mut PoolDownload<'_>, count: usize) -> Vec<usize> {
    let next = download.scheduler.next_delivery_position();
    (next..count)
        .filter(|position| download.scheduler.take_kept(*position))
        .collect()
}

#[test]
fn passing_the_blocks_of_the_node_are_handed_over_in_their_order() {
    let mut scene = Scene::new("own");
    let blocks = blocks();
    let (reader, places) = stored(&scene, &blocks);
    let own_blocks = OwnBlocks::new(reader, places);

    let mut download = scene.download_of(&blocks).holding(own_blocks);

    assert_eq!(blocks_handed_over(&mut download), blocks);
    assert_eq!(download.in_memory_bytes, 0);
}

#[test]
fn neutral_a_node_that_holds_none_asks_for_them_all() {
    let mut scene = Scene::new("own-none");
    let blocks = blocks();
    let (reader, _places) = stored(&scene, &blocks);
    let own_blocks = OwnBlocks::new(reader, vec![None; blocks.len()]);
    assert!(own_blocks.is_none());

    let mut download = scene.download_of(&blocks).holding(own_blocks);

    let asked = positions_to_ask(&mut download, blocks.len());
    assert_eq!(asked.len(), blocks.len());
}

/// The place of another block is given for the third one, as if the disk had changed under it.
#[test]
fn breaking_a_block_that_does_not_read_is_asked_of_the_peers() {
    let mut scene = Scene::new("own-damaged");
    let blocks = blocks();
    let (reader, mut places) = stored(&scene, &blocks);
    places[2] = places[3];
    let mut download = scene
        .download_of(&blocks)
        .holding(OwnBlocks::new(reader, places));

    let first_batch = download.next_received_batch().unwrap().unwrap();

    assert_eq!(first_batch.batch.blocks(), &blocks[..2]);
    assert_eq!(positions_to_ask(&mut download, blocks.len()), [2]);
}

/// A node without a peer validates what it has: the block that it lacks may never come.
#[test]
fn passing_the_blocks_before_one_that_nobody_can_give_are_handed_over_at_once() {
    let mut scene = Scene::new("own-alone");
    let blocks = blocks();
    let (reader, mut places) = stored(&scene, &blocks);
    places[2] = None;
    let mut download = scene
        .download_of(&blocks)
        .holding(OwnBlocks::new(reader, places));
    let started_at = Instant::now();

    let first_batch = download.next_received_batch().unwrap().unwrap();

    assert_eq!(first_batch.batch.blocks(), &blocks[..2]);
    assert!(started_at.elapsed() < LONGEST_BATCH_FILLING);
}

/// Only those that the node lacks are asked for.
#[test]
fn derived_the_peers_are_asked_for_the_others_alone() {
    let mut scene = Scene::new("own-some");
    let blocks = blocks();
    let (reader, mut places) = stored(&scene, &blocks);
    places[4] = None;
    places[9] = None;

    let mut download = scene
        .download_of(&blocks)
        .holding(OwnBlocks::new(reader, places));

    assert_eq!(positions_to_ask(&mut download, blocks.len()), [4, 9]);
}
