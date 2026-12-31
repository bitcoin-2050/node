//! Which `getbspent` the BIP-455 client sends next ([`crate::swiftsync::peer_source`]).

/// Requests sent and not answered, at most: four times what the node keeps of blocks in flight per
/// peer, since an answer is a fraction of its block.
pub const MAX_REQUESTS_IN_FLIGHT: u32 = 64;
/// Bytes of answers received and not yet taken by the validation, at most, before no request more
/// is sent.
pub const MAX_BUFFERED_ANSWER_BYTES: usize = 32 * 1024 * 1024;

/// The client's window of requests (module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchWindow {
    next_request_height: u32,
    last_height: u32,
    in_flight: u32,
    buffered_bytes: usize,
}

impl FetchWindow {
    /// A window asking for every height from `first_height` to `last_height`.
    #[must_use]
    pub fn new(first_height: u32, last_height: u32) -> FetchWindow {
        FetchWindow {
            next_request_height: first_height,
            last_height,
            in_flight: 0,
            buffered_bytes: 0,
        }
    }

    /// The next height to ask for, counted in flight, when the window has room.
    pub fn next_request(&mut self) -> Option<u32> {
        let has_room = self.in_flight < MAX_REQUESTS_IN_FLIGHT
            && self.buffered_bytes < MAX_BUFFERED_ANSWER_BYTES;
        if !has_room || self.next_request_height > self.last_height {
            return None;
        }
        let height = self.next_request_height;
        self.next_request_height = self.next_request_height.saturating_add(1);
        self.in_flight = self.in_flight.saturating_add(1);
        Some(height)
    }

    /// An answer of `size_bytes` arrived: one request fewer in flight, its bytes held.
    pub fn answer_arrived(&mut self, size_bytes: usize) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.buffered_bytes = self.buffered_bytes.saturating_add(size_bytes);
    }

    /// The validation took an answer of `size_bytes`: its bytes are no longer held.
    pub fn answer_taken(&mut self, size_bytes: usize) {
        self.buffered_bytes = self.buffered_bytes.saturating_sub(size_bytes);
    }

    /// Whether answers are awaited.
    #[must_use]
    pub fn has_requests_in_flight(&self) -> bool {
        self.in_flight > 0
    }

    /// Requests sent and not answered.
    #[must_use]
    pub fn requests_in_flight(&self) -> u32 {
        self.in_flight
    }
}

#[cfg(test)]
mod tests {
    use super::{FetchWindow, MAX_BUFFERED_ANSWER_BYTES, MAX_REQUESTS_IN_FLIGHT};

    /// Every height requested until the window is full.
    fn fill(window: &mut FetchWindow) -> Vec<u32> {
        let mut requested = Vec::new();
        while let Some(height) = window.next_request() {
            requested.push(height);
        }
        requested
    }

    /// A fresh window asks for the next heights at once, up to its bound.
    #[test]
    fn passing_a_fresh_window_asks_for_the_next_heights_at_once() {
        let mut window = FetchWindow::new(1, 1_000);

        let requested = fill(&mut window);

        let expected: Vec<u32> = (1..=MAX_REQUESTS_IN_FLIGHT).collect();
        assert_eq!(requested, expected);
        assert_eq!(window.requests_in_flight(), MAX_REQUESTS_IN_FLIGHT);
    }

    /// Answers held past the byte bound stop the requests, whatever is in flight.
    #[test]
    fn breaking_answers_held_past_the_bound_stop_the_requests() {
        let mut window = FetchWindow::new(1, 1_000);
        fill(&mut window);

        window.answer_arrived(MAX_BUFFERED_ANSWER_BYTES);

        assert_eq!(window.requests_in_flight(), MAX_REQUESTS_IN_FLIGHT - 1);
        assert_eq!(window.next_request(), None);
    }

    /// Answers taken by the validation change nothing in flight.
    #[test]
    fn neutral_taking_an_answer_changes_nothing_in_flight() {
        let mut window = FetchWindow::new(1, 1_000);
        fill(&mut window);
        window.answer_arrived(100);
        let in_flight = window.requests_in_flight();

        window.answer_taken(100);

        assert_eq!(window.requests_in_flight(), in_flight);
    }

    /// Each answer that arrives opens one request more, the next height; taking held answers opens
    /// the window again once the byte bound was reached.
    #[test]
    fn inverse_an_answer_arrived_then_taken_opens_the_window_again() {
        let mut window = FetchWindow::new(1, 1_000);
        fill(&mut window);

        window.answer_arrived(10);
        let after_arrival = window.next_request();
        window.answer_arrived(MAX_BUFFERED_ANSWER_BYTES);
        let while_full = window.next_request();
        window.answer_taken(MAX_BUFFERED_ANSWER_BYTES);
        let after_taking = window.next_request();

        assert_eq!(after_arrival, Some(MAX_REQUESTS_IN_FLIGHT + 1));
        assert_eq!(while_full, None);
        assert_eq!(after_taking, Some(MAX_REQUESTS_IN_FLIGHT + 2));
    }

    /// No height past the last one is asked, and each once: a short chain asks for each of its
    /// heights and nothing more.
    #[test]
    fn derived_each_height_to_the_last_is_asked_once() {
        let mut window = FetchWindow::new(1, 10);

        let mut requested = fill(&mut window);
        for _ in 0..10 {
            window.answer_arrived(1);
            requested.extend(fill(&mut window));
        }

        assert_eq!(requested, (1..=10).collect::<Vec<u32>>());
        assert!(!window.has_requests_in_flight());
    }
}
