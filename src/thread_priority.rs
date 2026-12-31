//! Which threads take the processors first, when there are fewer cores than work.

/// How far behind the others, on Linux's scale of niceness: at its end, a thread that competes for a core
/// gets about a sixtieth of it, and a whole one when nobody else wants it. At 10, the history took a
/// tenth of the way to the tip where every core is busy.
#[cfg(target_os = "linux")]
const BEHIND_THE_OTHERS: i32 = 19;

/// From now on the calling thread, and every thread it starts, takes what the others leave of the
/// processors. For the history: the way to the tip, the wallets and the peers go before it.
///
/// Linux alone has a niceness for each thread; elsewhere it belongs to the whole program, and nothing
/// changes.
pub fn go_behind_the_others() {
    #[cfg(target_os = "linux")]
    lower_the_calling_thread();
}

#[cfg(target_os = "linux")]
fn lower_the_calling_thread() {
    // For Linux, no process named means the calling thread.
    let lowered = rustix::process::getpriority_process(None).and_then(|niceness| {
        // A node started behind the other programs stays where it is: nothing may go up again.
        rustix::process::setpriority_process(None, niceness.max(BEHIND_THE_OTHERS))
    });
    if let Err(refusal) = lowered {
        crate::log_warning!("the history competes with the rest of the node: {refusal}");
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::thread;

    use super::go_behind_the_others;

    const HAS_NICENESS_BY_THREAD: bool = cfg!(target_os = "linux");
    /// What `go_behind_the_others` leads to, on Linux.
    const EXPECTED_NICENESS: i32 = 19;

    fn own_niceness() -> i32 {
        rustix::process::getpriority_process(None).unwrap()
    }

    fn expected_from(started_at: i32) -> i32 {
        if HAS_NICENESS_BY_THREAD {
            started_at.max(EXPECTED_NICENESS)
        } else {
            started_at
        }
    }

    #[test]
    fn passing_a_thread_goes_behind_the_others() {
        let (before, after) = thread::spawn(|| {
            let before = own_niceness();
            go_behind_the_others();
            (before, own_niceness())
        })
        .join()
        .unwrap();

        assert_eq!(after, expected_from(before));
    }

    /// Of a node started with `nice`, the history still goes behind; asked twice, it stays there: to go
    /// up again would be refused.
    #[test]
    fn breaking_a_thread_already_behind_goes_to_the_end_and_stays_there() {
        const STARTED_BEHIND: i32 = 15;
        if !HAS_NICENESS_BY_THREAD {
            return;
        }

        let (once, twice) = thread::spawn(|| {
            rustix::process::setpriority_process(None, STARTED_BEHIND).unwrap();
            go_behind_the_others();
            let once = own_niceness();
            go_behind_the_others();
            (once, own_niceness())
        })
        .join()
        .unwrap();

        assert_eq!((once, twice), (EXPECTED_NICENESS, EXPECTED_NICENESS));
    }

    #[test]
    fn neutral_the_other_threads_keep_their_place() {
        let before = own_niceness();

        thread::spawn(go_behind_the_others).join().unwrap();

        assert_eq!(own_niceness(), before);
    }

    /// The history checks its blocks on threads of its own: they go behind with it.
    #[test]
    fn derived_the_threads_it_starts_go_with_it() {
        let (own, started) = thread::spawn(|| {
            go_behind_the_others();
            (own_niceness(), thread::spawn(own_niceness).join().unwrap())
        })
        .join()
        .unwrap();

        assert_eq!(started, own);
    }
}
