//! BIP157's block filters served to peers (`-peerblockfilters`).1 serves them, from the basic
//! filter index ([`crate::block_filter_index`]).

use bitcoin2050_primitives::{BlockHash, ByteReader, Hash256, write_compact_size};

use crate::block_filter_index::BlockFilterIndex;

/// `getcfilters`.
pub const GET_FILTERS_COMMAND: &str = "getcfilters";
/// `cfilter`.
pub const FILTER_COMMAND: &str = "cfilter";
/// `getcfheaders`.
pub const GET_FILTER_HEADERS_COMMAND: &str = "getcfheaders";
/// `cfheaders`.
pub const FILTER_HEADERS_COMMAND: &str = "cfheaders";
/// `getcfcheckpt`.
pub const GET_FILTER_CHECKPOINT_COMMAND: &str = "getcfcheckpt";
/// `cfcheckpt`.
pub const FILTER_CHECKPOINT_COMMAND: &str = "cfcheckpt";
/// The basic filter's type byte (BIP158).
pub const BASIC_FILTER_TYPE_BYTE: u8 = 0;
/// The most filters one `getcfilters` may ask (BIP157).
pub const MAX_GET_FILTERS_SIZE: u32 = 1_000;
/// The most filter hashes one `getcfheaders` may ask (BIP157).
pub const MAX_GET_FILTER_HEADERS_SIZE: u32 = 2_000;
/// The spacing of the checkpoints of `cfcheckpt` (BIP157).
pub const FILTER_CHECKPOINT_INTERVAL: u32 = 1_000;

/// One of the three requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterRequest {
    /// `getcfilters`: each filter from `start_height` to `stop_hash`.
    Filters {
        /// The filter type asked.
        filter_type: u8,
        /// The first height.
        start_height: u32,
        /// The last block.
        stop_hash: BlockHash,
    },
    /// `getcfheaders`: the filter hashes from `start_height` to `stop_hash`, and the header before
    /// them.
    Headers {
        /// The filter type asked.
        filter_type: u8,
        /// The first height.
        start_height: u32,
        /// The last block.
        stop_hash: BlockHash,
    },
    /// `getcfcheckpt`: the headers at every thousandth block up to `stop_hash`.
    Checkpoint {
        /// The filter type asked.
        filter_type: u8,
        /// The last block.
        stop_hash: BlockHash,
    },
}

/// Why a request ends the connection, in the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterRequestRefusal {
    /// The bytes do not read as the request.
    Malformed,
    /// Not the basic type, or the node does not serve filters.
    UnsupportedType,
    /// The stop block is not on the active chain.
    InvalidStopHash,
    /// The start is past the stop.
    InvalidStartHeight {
        /// The height of the first block asked about.
        start_height: u32,
        /// The height of the last.
        stop_height: u32,
    },
    /// More blocks than the limit.
    TooManyBlocks,
}

impl FilterRequestRefusal {
    /// The debug line's reason.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            FilterRequestRefusal::Malformed => "malformed block filter request",
            FilterRequestRefusal::UnsupportedType => "peer requested unsupported block filter type",
            FilterRequestRefusal::InvalidStopHash => "peer requested invalid block hash",
            FilterRequestRefusal::InvalidStartHeight { .. } => {
                "peer sent invalid getcfilters/getcfheaders"
            }
            FilterRequestRefusal::TooManyBlocks => "peer requested too many cfilters/cfheaders",
        }
    }
}

impl FilterRequest {
    /// The last block asked about.
    #[must_use]
    pub fn stop_hash(&self) -> BlockHash {
        match self {
            FilterRequest::Filters { stop_hash, .. }
            | FilterRequest::Headers { stop_hash, .. }
            | FilterRequest::Checkpoint { stop_hash, .. } => *stop_hash,
        }
    }
}

/// The chain a request is answered on, which ends at the block asked about or goes past it: its hashes by height, and
/// the height of a block on it.
pub trait FilterChain {
    /// The height of `block_hash`, if it is on this chain.
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<u32>;
    /// The hash of the active block at `height`.
    fn active_hash_at(&self, height: u32) -> Option<BlockHash>;
}

/// Reads a request of `command` from `payload`; `None` for another command.
///
/// # Errors
///
/// [`FilterRequestRefusal::Malformed`] when the bytes do not read.
#[must_use]
pub fn decode_request(
    command: &str,
    payload: &[u8],
) -> Option<Result<FilterRequest, FilterRequestRefusal>> {
    let mut reader = ByteReader::new(payload);
    let request = match command {
        GET_FILTERS_COMMAND => {
            read_ranged(&mut reader).map(|(filter_type, start_height, stop_hash)| {
                FilterRequest::Filters {
                    filter_type,
                    start_height,
                    stop_hash,
                }
            })
        }
        GET_FILTER_HEADERS_COMMAND => {
            read_ranged(&mut reader).map(|(filter_type, start_height, stop_hash)| {
                FilterRequest::Headers {
                    filter_type,
                    start_height,
                    stop_hash,
                }
            })
        }
        GET_FILTER_CHECKPOINT_COMMAND => read_checkpoint(&mut reader),
        _ => return None,
    };
    Some(request)
}

fn read_ranged(reader: &mut ByteReader<'_>) -> Result<(u8, u32, BlockHash), FilterRequestRefusal> {
    let filter_type = reader
        .read_u8()
        .map_err(|_cut| FilterRequestRefusal::Malformed)?;
    let start_height = reader
        .read_u32_le()
        .map_err(|_cut| FilterRequestRefusal::Malformed)?;
    let stop_hash = read_hash(reader)?;
    Ok((filter_type, start_height, stop_hash))
}

fn read_checkpoint(reader: &mut ByteReader<'_>) -> Result<FilterRequest, FilterRequestRefusal> {
    let filter_type = reader
        .read_u8()
        .map_err(|_cut| FilterRequestRefusal::Malformed)?;
    let stop_hash = read_hash(reader)?;
    Ok(FilterRequest::Checkpoint {
        filter_type,
        stop_hash,
    })
}

fn read_hash(reader: &mut ByteReader<'_>) -> Result<BlockHash, FilterRequestRefusal> {
    let bytes = reader
        .read_bytes(32)
        .map_err(|_cut| FilterRequestRefusal::Malformed)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_short| FilterRequestRefusal::Malformed)?;
    Ok(BlockHash::from_hash(Hash256::from_bytes(array)))
}

/// What a request gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterAnswer {
    /// These messages, each `(command, payload)`.
    Messages(Vec<(&'static str, Vec<u8>)>),
    /// Nothing: the index has not reached the stop block.
    Nothing,
    /// The connection ends.
    Disconnect(FilterRequestRefusal),
}

/// The answer to `request` on `chain` from `index`; `None` when the node serves no filters, which
/// ends the connection as an unsupported type.
#[must_use]
pub fn answer_request(
    request: FilterRequest,
    chain: &dyn FilterChain,
    index: Option<&BlockFilterIndex>,
) -> FilterAnswer {
    let Some(index) = index else {
        return FilterAnswer::Disconnect(FilterRequestRefusal::UnsupportedType);
    };
    let outcome = match request {
        FilterRequest::Filters {
            filter_type,
            start_height,
            stop_hash,
        } => prepare(
            chain,
            filter_type,
            Some(start_height),
            stop_hash,
            MAX_GET_FILTERS_SIZE,
        )
        .map(|range| filters_answer(chain, index, range)),
        FilterRequest::Headers {
            filter_type,
            start_height,
            stop_hash,
        } => prepare(
            chain,
            filter_type,
            Some(start_height),
            stop_hash,
            MAX_GET_FILTER_HEADERS_SIZE,
        )
        .map(|range| headers_answer(chain, index, range)),
        FilterRequest::Checkpoint {
            filter_type,
            stop_hash,
        } => prepare(chain, filter_type, None, stop_hash, u32::MAX)
            .map(|range| checkpoint_answer(chain, index, range)),
    };
    match outcome {
        Ok(answer) => answer,
        Err(refusal) => FilterAnswer::Disconnect(refusal),
    }
}

/// The heights a request covers, checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestRange {
    start_height: u32,
    stop_height: u32,
    stop_hash: BlockHash,
}

fn prepare(
    chain: &dyn FilterChain,
    filter_type: u8,
    start_height: Option<u32>,
    stop_hash: BlockHash,
    max_block_count: u32,
) -> Result<RequestRange, FilterRequestRefusal> {
    if filter_type != BASIC_FILTER_TYPE_BYTE {
        return Err(FilterRequestRefusal::UnsupportedType);
    }
    let stop_height = chain
        .active_height_of(&stop_hash)
        .ok_or(FilterRequestRefusal::InvalidStopHash)?;
    let start_height = start_height.unwrap_or(0);
    if start_height > stop_height {
        return Err(FilterRequestRefusal::InvalidStartHeight {
            start_height,
            stop_height,
        });
    }
    if stop_height - start_height >= max_block_count {
        return Err(FilterRequestRefusal::TooManyBlocks);
    }
    Ok(RequestRange {
        start_height,
        stop_height,
        stop_hash,
    })
}

fn filters_answer(
    chain: &dyn FilterChain,
    index: &BlockFilterIndex,
    range: RequestRange,
) -> FilterAnswer {
    let mut messages = Vec::new();
    for height in range.start_height..=range.stop_height {
        let Some(block_hash) = chain.active_hash_at(height) else {
            return FilterAnswer::Nothing;
        };
        let Some((filter, _header)) = index.lookup(&block_hash) else {
            return FilterAnswer::Nothing;
        };
        let mut payload = vec![BASIC_FILTER_TYPE_BYTE];
        payload.extend_from_slice(block_hash.as_hash().as_bytes());
        write_compact_size(
            &mut payload,
            u64::try_from(filter.encoded().len()).unwrap_or(u64::MAX),
        );
        payload.extend_from_slice(filter.encoded());
        messages.push((FILTER_COMMAND, payload));
    }
    FilterAnswer::Messages(messages)
}

fn headers_answer(
    chain: &dyn FilterChain,
    index: &BlockFilterIndex,
    range: RequestRange,
) -> FilterAnswer {
    let previous_header = match range.start_height.checked_sub(1) {
        None => Hash256::ZERO,
        Some(previous_height) => {
            let Some(previous_hash) = chain.active_hash_at(previous_height) else {
                return FilterAnswer::Nothing;
            };
            let Some(header) = index.header_of(&previous_hash) else {
                return FilterAnswer::Nothing;
            };
            header
        }
    };
    let mut filter_hashes = Vec::new();
    for height in range.start_height..=range.stop_height {
        let Some(block_hash) = chain.active_hash_at(height) else {
            return FilterAnswer::Nothing;
        };
        let Some(filter_hash) = index.filter_hash_of(&block_hash) else {
            return FilterAnswer::Nothing;
        };
        filter_hashes.push(filter_hash);
    }
    let mut payload = vec![BASIC_FILTER_TYPE_BYTE];
    payload.extend_from_slice(range.stop_hash.as_hash().as_bytes());
    payload.extend_from_slice(previous_header.as_bytes());
    write_hash_list(&mut payload, &filter_hashes);
    FilterAnswer::Messages(vec![(FILTER_HEADERS_COMMAND, payload)])
}

fn checkpoint_answer(
    chain: &dyn FilterChain,
    index: &BlockFilterIndex,
    range: RequestRange,
) -> FilterAnswer {
    let mut headers = Vec::new();
    let mut height = FILTER_CHECKPOINT_INTERVAL;
    while height <= range.stop_height {
        let Some(block_hash) = chain.active_hash_at(height) else {
            return FilterAnswer::Nothing;
        };
        let Some(header) = index.header_of(&block_hash) else {
            return FilterAnswer::Nothing;
        };
        headers.push(header);
        height = height.saturating_add(FILTER_CHECKPOINT_INTERVAL);
    }
    let mut payload = vec![BASIC_FILTER_TYPE_BYTE];
    payload.extend_from_slice(range.stop_hash.as_hash().as_bytes());
    write_hash_list(&mut payload, &headers);
    FilterAnswer::Messages(vec![(FILTER_CHECKPOINT_COMMAND, payload)])
}

fn write_hash_list(payload: &mut Vec<u8>, hashes: &[Hash256]) {
    write_compact_size(payload, u64::try_from(hashes.len()).unwrap_or(u64::MAX));
    for hash in hashes {
        payload.extend_from_slice(hash.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::block_filter_index::{INDEX_FILE_NAME, IndexRecord, encode_index_record};

    struct StraightChain {
        tip_height: u32,
    }

    fn hash_of_height(height: u32) -> BlockHash {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&height.to_le_bytes());
        bytes[31] = 0x55;
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    impl FilterChain for StraightChain {
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<u32> {
            let bytes = block_hash.as_hash().as_bytes();
            let height = u32::from_le_bytes(bytes[..4].try_into().ok()?);
            (bytes[31] == 0x55 && height <= self.tip_height).then_some(height)
        }

        fn active_hash_at(&self, height: u32) -> Option<BlockHash> {
            (height <= self.tip_height).then(|| hash_of_height(height))
        }
    }

    fn ranged_payload(filter_type: u8, start_height: u32, stop_height: u32) -> Vec<u8> {
        let mut payload = vec![filter_type];
        payload.extend_from_slice(&start_height.to_le_bytes());
        payload.extend_from_slice(hash_of_height(stop_height).as_hash().as_bytes());
        payload
    }

    #[test]
    fn passing_a_getcfilters_reads_back_its_fields() {
        let payload = ranged_payload(0, 5, 9);

        let request = decode_request(GET_FILTERS_COMMAND, &payload)
            .unwrap()
            .unwrap();

        assert_eq!(
            request,
            FilterRequest::Filters {
                filter_type: 0,
                start_height: 5,
                stop_hash: hash_of_height(9),
            }
        );
    }

    /// An index of the filters of `heights`, each of the header `FILTER_HEADER`, in a directory of
    /// its own named `name`.
    fn index_of(name: &str, heights: &[u32]) -> (BlockFilterIndex, PathBuf) {
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-filter-serving-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mut records = Vec::new();
        for height in heights {
            records.extend(encode_index_record(&IndexRecord {
                block_hash: hash_of_height(*height),
                height: *height,
                header: FILTER_HEADER,
                filter: vec![0],
            }));
        }
        std::fs::write(directory.join(INDEX_FILE_NAME), records).unwrap();
        (BlockFilterIndex::open(&directory).unwrap(), directory)
    }

    const FILTER_HEADER: Hash256 = Hash256::from_bytes([7; 32]);

    /// The headers of the checkpoints are in memory: no filter is read for them.
    #[test]
    fn derived_checkpoints_are_answered_without_the_filters() {
        let chain = StraightChain { tip_height: 2_000 };
        let (index, directory) = index_of("checkpoints", &[1_000, 2_000]);
        std::fs::write(directory.join(INDEX_FILE_NAME), []).unwrap();

        let request = FilterRequest::Checkpoint {
            filter_type: 0,
            stop_hash: hash_of_height(2_000),
        };
        let answer = answer_request(request, &chain, Some(&index));

        let mut payload = vec![BASIC_FILTER_TYPE_BYTE];
        payload.extend_from_slice(hash_of_height(2_000).as_hash().as_bytes());
        write_hash_list(&mut payload, &[FILTER_HEADER; 2]);
        let expected = vec![(FILTER_CHECKPOINT_COMMAND, payload)];
        assert_eq!(answer, FilterAnswer::Messages(expected));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Asked again, the hashes of the filters are answered without reading them again.
    #[test]
    fn derived_filter_headers_asked_again_read_no_filter() {
        let chain = StraightChain { tip_height: 3 };
        let (index, directory) = index_of("headers", &[0, 1, 2, 3]);
        let request = FilterRequest::Headers {
            filter_type: 0,
            start_height: 1,
            stop_hash: hash_of_height(3),
        };

        let first = answer_request(request, &chain, Some(&index));
        std::fs::write(directory.join(INDEX_FILE_NAME), []).unwrap();
        let again = answer_request(request, &chain, Some(&index));

        assert!(matches!(first, FilterAnswer::Messages(_)), "{first:?}");
        assert_eq!(again, first);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_more_than_a_thousand_filters_ends_the_connection() {
        let chain = StraightChain { tip_height: 5_000 };
        let request = FilterRequest::Filters {
            filter_type: 0,
            start_height: 0,
            stop_hash: hash_of_height(1_000),
        };
        let directory = crate::test_folders::own_folder()
            .join(format!("bitcoin2050-bip157-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&directory));
        let index = BlockFilterIndex::open(&directory).unwrap();

        let answer = answer_request(request, &chain, Some(&index));

        assert_eq!(
            answer,
            FilterAnswer::Disconnect(FilterRequestRefusal::TooManyBlocks)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Each block asked for comes with its filter, from the first to the last.
    #[test]
    fn passing_the_filters_asked_for_are_sent_in_order() {
        let chain = StraightChain { tip_height: 3 };
        let (index, directory) = index_of("filters", &[0, 1, 2, 3]);
        let request = FilterRequest::Filters {
            filter_type: 0,
            start_height: 1,
            stop_hash: hash_of_height(3),
        };

        let answer = answer_request(request, &chain, Some(&index));

        let message_at = |height: u32| {
            let hash = hash_of_height(height);
            let payload = [&[0][..], hash.as_hash().as_bytes(), &[1, 0]].concat();
            (FILTER_COMMAND, payload)
        };
        let expected = [1, 2, 3].map(message_at).to_vec();
        assert_eq!(answer, FilterAnswer::Messages(expected));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The headers from the genesis block on follow a header of zeros.
    #[test]
    fn derived_the_headers_from_the_first_block_follow_zeros() {
        let chain = StraightChain { tip_height: 1 };
        let (index, directory) = index_of("first-headers", &[0, 1]);
        let request = decode_request(GET_FILTER_HEADERS_COMMAND, &ranged_payload(0, 0, 1));

        let answer = answer_request(request.unwrap().unwrap(), &chain, Some(&index));

        let FilterAnswer::Messages(messages) = answer else {
            unreachable!("the index holds both blocks: {answer:?}");
        };
        let (command, payload) = &messages[0];
        assert_eq!(*command, FILTER_HEADERS_COMMAND);
        assert_eq!(payload[33..65], [0; 32]);
        assert_eq!((payload[65], payload.len()), (2, 65 + 1 + 2 * 32));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A block the index has not reached yet is no fault of the peer: nothing is sent.
    #[test]
    fn neutral_a_block_not_indexed_yet_gets_no_answer() {
        let chain = StraightChain { tip_height: 2_000 };
        let (index, directory) = index_of("behind", &[0, 1]);
        let stop_hash = hash_of_height(2_000);
        let ranged = |start_height| {
            [
                FilterRequest::Filters {
                    filter_type: 0,
                    start_height,
                    stop_hash,
                },
                FilterRequest::Headers {
                    filter_type: 0,
                    start_height,
                    stop_hash,
                },
            ]
        };
        let checkpoint = FilterRequest::Checkpoint {
            filter_type: 0,
            stop_hash,
        };

        for request in ranged(1_500)
            .into_iter()
            .chain(ranged(2_000))
            .chain([checkpoint])
        {
            let answer = answer_request(request, &chain, Some(&index));
            assert_eq!(answer, FilterAnswer::Nothing, "{request:?}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Each request the node ends a connection for, with the reason the log gives.
    #[test]
    fn breaking_each_wrong_request_ends_the_connection_with_its_reason() {
        let chain = StraightChain { tip_height: 5_000 };
        let (index, directory) = index_of("wrong", &[]);
        let reason_of = |command: &str, payload: &[u8]| {
            let request = match decode_request(command, payload).unwrap() {
                Ok(request) => request,
                Err(refusal) => return refusal.reason(),
            };
            match answer_request(request, &chain, Some(&index)) {
                FilterAnswer::Disconnect(refusal) => refusal.reason(),
                other => unreachable!("{command}: {other:?}"),
            }
        };
        let malformed = "malformed block filter request";

        for command in [GET_FILTERS_COMMAND, GET_FILTER_HEADERS_COMMAND] {
            for (payload, reason) in [
                (vec![], malformed),
                (vec![0, 1], malformed),
                (ranged_payload(0, 1, 2)[..36].to_vec(), malformed),
                (
                    ranged_payload(1, 1, 2),
                    "peer requested unsupported block filter type",
                ),
                (
                    ranged_payload(0, 1, 5_001),
                    "peer requested invalid block hash",
                ),
                (
                    ranged_payload(0, 3, 2),
                    "peer sent invalid getcfilters/getcfheaders",
                ),
                (
                    ranged_payload(0, 0, 4_000),
                    "peer requested too many cfilters/cfheaders",
                ),
            ] {
                assert_eq!(reason_of(command, &payload), reason);
            }
        }
        assert_eq!(reason_of(GET_FILTER_CHECKPOINT_COMMAND, &[]), malformed);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn neutral_another_command_is_not_a_filter_request() {
        assert_eq!(decode_request("getheaders", &[]), None);
    }

    #[test]
    fn inverse_a_node_serving_no_filters_ends_the_connection_as_an_unsupported_type() {
        let chain = StraightChain { tip_height: 10 };
        let request = FilterRequest::Checkpoint {
            filter_type: 0,
            stop_hash: hash_of_height(10),
        };

        let answer = answer_request(request, &chain, None);

        assert_eq!(
            answer,
            FilterAnswer::Disconnect(FilterRequestRefusal::UnsupportedType)
        );
    }

    #[test]
    fn derived_a_stop_block_off_the_active_chain_ends_the_connection() {
        let chain = StraightChain { tip_height: 10 };

        let refused = prepare(&chain, 0, Some(0), hash_of_height(11), MAX_GET_FILTERS_SIZE);

        assert_eq!(refused, Err(FilterRequestRefusal::InvalidStopHash));
        let cut = decode_request(GET_FILTER_CHECKPOINT_COMMAND, &[0, 1, 2]).unwrap();
        assert_eq!(cut, Err(FilterRequestRefusal::Malformed));
    }
}
