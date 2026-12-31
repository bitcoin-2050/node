//! A few threads that do the heavy work of a download on its blocks, and send each outcome back among
//! its peers' events: the download waits on one channel only, and never computes in place of them.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::peer_pool::PeerEvent;

/// What a thread does with a job: the event that says its outcome.
type Work<Job> = fn(Job) -> PeerEvent;

/// The threads of one download. Dropping them ends them: the jobs still queued are left undone, since
/// nobody awaits their outcomes any more.
#[derive(Debug)]
pub struct JobThreads<Job> {
    jobs: Option<Sender<Job>>,
    is_closing: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl<Job: Send + 'static> JobThreads<Job> {
    /// `thread_count` threads, each doing `work` and sending its outcomes to `outcomes`. `purpose`
    /// names them in the log if the system refuses one.
    #[must_use]
    pub fn start(
        thread_count: NonZeroUsize,
        purpose: &str,
        outcomes: &Sender<PeerEvent>,
        work: Work<Job>,
    ) -> JobThreads<Job> {
        let (jobs, job_receiver) = mpsc::channel();
        let shared_jobs = Arc::new(Mutex::new(job_receiver));
        let is_closing = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::with_capacity(thread_count.get());
        for _ in 0..thread_count.get() {
            let thread_jobs = Arc::clone(&shared_jobs);
            let thread_outcomes = outcomes.clone();
            let thread_is_closing = Arc::clone(&is_closing);
            let started = thread::Builder::new().spawn(move || {
                work_until_closed(&thread_jobs, &thread_outcomes, &thread_is_closing, work);
            });
            match started {
                Ok(handle) => threads.push(handle),
                Err(refusal) => {
                    // The threads there are take every job; without any, the caller does.
                    crate::log_warning!("a thread {purpose}: {refusal}");
                    break;
                }
            }
        }
        JobThreads {
            jobs: Some(jobs),
            is_closing,
            threads,
        }
    }

    /// No thread at all, as when the system refuses every one: each job comes back to the caller.
    #[cfg(test)]
    pub(crate) fn without_threads() -> JobThreads<Job> {
        JobThreads {
            jobs: None,
            is_closing: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        }
    }

    /// Queues `job` for the next free thread; gives it back when no thread is left to take it, for
    /// the caller to do it itself.
    ///
    /// # Errors
    ///
    /// The job itself, when every thread has ended.
    pub fn submit(&self, job: Job) -> Result<(), Box<Job>> {
        let Some(jobs) = &self.jobs else {
            return Err(Box::new(job));
        };
        jobs.send(job).map_err(|refused| Box::new(refused.0))
    }
}

impl<Job> Drop for JobThreads<Job> {
    fn drop(&mut self) {
        self.is_closing.store(true, Ordering::Release);
        // Hanging up wakes every thread waiting for a job: each then ends.
        self.jobs = None;
        for handle in self.threads.drain(..) {
            // A thread that panicked has nothing left to hand over; its outcomes, if any, are
            // simply missing, and the download that awaited them is over.
            handle.join().ok();
        }
    }
}

/// A thread: takes jobs until the queue hangs up or the download goes away, sends each outcome back.
fn work_until_closed<Job>(
    jobs: &Mutex<Receiver<Job>>,
    outcomes: &Sender<PeerEvent>,
    is_closing: &AtomicBool,
    work: Work<Job>,
) {
    loop {
        let Some(job) = next_job(jobs) else {
            return;
        };
        if is_closing.load(Ordering::Acquire) {
            continue;
        }
        if outcomes.send(work(job)).is_err() {
            return;
        }
    }
}

/// The next job, or `None` once the queue hung up. A lock poisoned by a thread that panicked ends
/// this thread too: the download then does its jobs itself.
fn next_job<Job>(jobs: &Mutex<Receiver<Job>>) -> Option<Job> {
    let receiver = jobs.lock().ok()?;
    receiver.recv().ok()
}
