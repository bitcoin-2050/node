//! What the node calls itself to its peers: BIP14's `/name:version/`, with the comments that the
//! operator adds (`-uacomment`).

use std::fmt;

use bitcoin2050_p2p::constants::MAX_USER_AGENT_BYTES;

/// The product's name without its space, and the version.
pub const NAME_AND_VERSION: &str = concat!("/Bitcoin2050:", env!("CARGO_PKG_VERSION"), "/");
/// What stands between two comments (BIP14).
const COMMENT_SEPARATOR: &str = "; ";
/// The marks a comment may hold beside letters and digits: those that say nothing to a terminal nor to
/// a reader of BIP14, which is why the slash, the colon and the brackets are not among them.
const SAFE_COMMENT_MARKS: &str = " .,;-_?@";

/// The user agent of this node, the same for its whole run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnUserAgent(&'static str);

/// Why a comment of the operator is not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommentRefusal {
    /// It holds something else than letters, digits and [`SAFE_COMMENT_MARKS`].
    UnsafeCharacters { comment: String },
    /// With all the comments, the user agent is longer than a peer accepts.
    TooLong { length_bytes: usize },
}

impl Default for OwnUserAgent {
    /// The name and the version alone.
    fn default() -> OwnUserAgent {
        OwnUserAgent(NAME_AND_VERSION)
    }
}

impl OwnUserAgent {
    /// The user agent with `comments`, in their order.
    ///
    /// # Errors
    ///
    /// [`CommentRefusal`].
    pub fn with_comments(comments: &[&str]) -> Result<OwnUserAgent, CommentRefusal> {
        if comments.is_empty() {
            return Ok(OwnUserAgent::default());
        }
        let is_unsafe = |comment: &&&str| !comment.chars().all(is_safe_in_a_comment);
        if let Some(comment) = comments.iter().find(is_unsafe) {
            return Err(CommentRefusal::UnsafeCharacters {
                comment: (*comment).to_owned(),
            });
        }
        let name_and_version = NAME_AND_VERSION.trim_end_matches('/');
        let text = format!("{name_and_version}({})/", comments.join(COMMENT_SEPARATOR));
        if text.len() > MAX_USER_AGENT_BYTES {
            return Err(CommentRefusal::TooLong {
                length_bytes: text.len(),
            });
        }
        // Made once, at the start of the program, and said to every peer until its end.
        Ok(OwnUserAgent(text.leak()))
    }

    /// As it goes to a peer.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

fn is_safe_in_a_comment(letter: char) -> bool {
    letter.is_ascii_alphanumeric() || SAFE_COMMENT_MARKS.contains(letter)
}

impl fmt::Display for CommentRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommentRefusal::UnsafeCharacters { comment } => write!(
                formatter,
                "User Agent comment ({comment}) contains unsafe characters."
            ),
            CommentRefusal::TooLong { length_bytes } => write!(
                formatter,
                "Total length of network version string ({length_bytes}) exceeds maximum length ({MAX_USER_AGENT_BYTES}). Reduce the number or size of uacomments."
            ),
        }
    }
}

impl std::error::Error for CommentRefusal {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_the_comments_follow_the_version_between_brackets() {
        let user_agent = OwnUserAgent::with_comments(&["north", "rack 2"]).unwrap();
        let expected = format!("/Bitcoin2050:{}(north; rack 2)/", env!("CARGO_PKG_VERSION"));
        assert_eq!(user_agent.as_str(), expected);
    }

    #[test]
    fn breaking_a_comment_that_could_pass_for_another_name_is_refused() {
        for comment in ["a/b", "a:b", "(a", "a)", "₿", "a\n"] {
            let refusal = OwnUserAgent::with_comments(&["fine", comment]).unwrap_err();
            let expected = CommentRefusal::UnsafeCharacters {
                comment: comment.to_owned(),
            };
            assert_eq!(refusal, expected);
        }
    }

    #[test]
    fn neutral_without_a_comment_the_name_and_the_version_stand_alone() {
        let user_agent = OwnUserAgent::with_comments(&[]).unwrap();
        assert_eq!(user_agent, OwnUserAgent::default());
        assert_eq!(user_agent.as_str(), NAME_AND_VERSION);
    }

    #[test]
    fn inverse_the_comments_are_read_back_from_what_a_peer_receives() {
        let user_agent = OwnUserAgent::with_comments(&["one", "two"]).unwrap();
        let (_, after_the_bracket) = user_agent.as_str().split_once('(').unwrap();
        let comments = after_the_bracket.strip_suffix(")/").unwrap();
        let read_back: Vec<&str> = comments.split(COMMENT_SEPARATOR).collect();
        assert_eq!(read_back, ["one", "two"]);
    }

    #[test]
    fn derived_the_longest_user_agent_a_peer_accepts_is_accepted_and_one_byte_more_is_not() {
        let brackets_length = "()".len();
        let longest_comment = MAX_USER_AGENT_BYTES - NAME_AND_VERSION.len() - brackets_length;
        let comment = "a".repeat(longest_comment);
        let user_agent = OwnUserAgent::with_comments(&[&comment]).unwrap();
        assert_eq!(user_agent.as_str().len(), MAX_USER_AGENT_BYTES);
        let refusal = OwnUserAgent::with_comments(&[&comment, ""]).unwrap_err();
        let length_bytes = MAX_USER_AGENT_BYTES + COMMENT_SEPARATOR.len();
        assert_eq!(refusal, CommentRefusal::TooLong { length_bytes });
        let text = refusal.to_string();
        assert!(text.contains("exceeds maximum length (256)"), "{text}");
    }
}
