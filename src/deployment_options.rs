//! `-vbparams`: when the soft fork that miners may signal on a test chain starts and ends. It brings no rule: programs are tried with it on
//! what miners signal.

use std::fmt;

use bitcoin2050_block_template::versionbits::DeploymentStart;

use crate::whole_number::read_whole_number;

/// The only soft fork that has such times.
const DEPLOYMENT_NAME: &str = "testdummy";
const SEPARATOR: char = ':';
/// The start of a soft fork that is active from the first block, as nodes write it.
const START_OF_AN_ACTIVE_ONE: i64 = -1;
/// The start of one that never starts.
const START_OF_NONE: i64 = -2;

/// When a soft fork starts and ends, in seconds since 1970, and the first height it may be active at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentTimes {
    pub start: i64,
    pub timeout: i64,
    pub min_activation_height: i64,
}

impl DeploymentTimes {
    /// What its start means.
    #[must_use]
    pub const fn starts(&self) -> DeploymentStart {
        match self.start {
            START_OF_AN_ACTIVE_ONE => DeploymentStart::BeforeTheFirstBlock,
            START_OF_NONE => DeploymentStart::Never,
            time => DeploymentStart::AtMedianTime(time),
        }
    }

    /// The first height it may be active at: any one, for a number under zero.
    #[must_use]
    pub fn first_active_height(&self) -> u32 {
        let most = i64::from(u32::MAX);
        u32::try_from(self.min_activation_height.clamp(0, most)).unwrap_or(u32::MAX)
    }
}

/// How [`DeploymentTimes`] write `start`.
#[must_use]
pub const fn start_time_of(start: DeploymentStart) -> i64 {
    match start {
        DeploymentStart::AtMedianTime(time) => time,
        DeploymentStart::Never => START_OF_NONE,
        DeploymentStart::BeforeTheFirstBlock => START_OF_AN_ACTIVE_ONE,
    }
}

impl fmt::Display for DeploymentTimes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Setting version bits activation parameters for {DEPLOYMENT_NAME} to start={}, timeout={}, min_activation_height={}",
            self.start, self.timeout, self.min_activation_height
        )
    }
}

/// Why a value of `-vbparams` is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentRefusal {
    /// It has not three fields, nor four.
    Fields,
    Start(String),
    Timeout(String),
    MinActivationHeight(String),
    /// No soft fork of that name has times.
    Name(String),
}

impl fmt::Display for DeploymentRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (fault, given) = match self {
            DeploymentRefusal::Fields => {
                return formatter.write_str(
                    "Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]",
                );
            }
            DeploymentRefusal::Start(given) => ("nStartTime", given),
            DeploymentRefusal::Timeout(given) => ("nTimeout", given),
            DeploymentRefusal::MinActivationHeight(given) => ("min_activation_height", given),
            DeploymentRefusal::Name(given) => ("deployment", given),
        };
        write!(formatter, "Invalid {fault} ({given})")
    }
}

impl std::error::Error for DeploymentRefusal {}

/// The times that the last of `given` says, each written `deployment:start:end[:min_activation_height]`; `None` when none is given.
///
/// # Errors
///
/// [`DeploymentRefusal`], for the first that does not read.
pub fn read_deployment_times<Text: AsRef<str>>(
    given: &[Text],
) -> Result<Option<DeploymentTimes>, DeploymentRefusal> {
    let mut times = None;
    for text in given {
        times = Some(times_of(text.as_ref())?);
    }
    Ok(times)
}

fn times_of(text: &str) -> Result<DeploymentTimes, DeploymentRefusal> {
    let fields: Vec<&str> = text.split(SEPARATOR).collect();
    let (name, start, timeout, height) = match fields.as_slice() {
        [name, start, timeout] => (*name, *start, *timeout, "0"),
        [name, start, timeout, height] => (*name, *start, *timeout, *height),
        _ => return Err(DeploymentRefusal::Fields),
    };
    let times = DeploymentTimes {
        start: read_whole_number(start)
            .ok_or_else(|| DeploymentRefusal::Start(start.to_owned()))?,
        timeout: read_whole_number(timeout)
            .ok_or_else(|| DeploymentRefusal::Timeout(timeout.to_owned()))?,
        min_activation_height: read_whole_number(height)
            .ok_or_else(|| DeploymentRefusal::MinActivationHeight(height.to_owned()))?,
    };
    if name != DEPLOYMENT_NAME {
        return Err(DeploymentRefusal::Name(name.to_owned()));
    }
    Ok(times)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_the_last_times_given_count() {
        let given = ["testdummy:5:6", "testdummy:1199145601:1230767999:432"];

        let times = read_deployment_times(&given).unwrap().unwrap();

        assert_eq!(times.starts(), DeploymentStart::AtMedianTime(1_199_145_601));
        assert_eq!(times.timeout, 1_230_767_999);
        assert_eq!(times.first_active_height(), 432);
        assert_eq!(read_deployment_times::<&str>(&[]), Ok(None));
    }

    #[test]
    fn inverse_the_two_starts_that_are_no_time_are_written_as_they_are_read() {
        for (text, start) in [
            ("testdummy:-1:0", DeploymentStart::BeforeTheFirstBlock),
            ("testdummy:-2:0:-7", DeploymentStart::Never),
            ("testdummy:-3:0", DeploymentStart::AtMedianTime(-3)),
        ] {
            let times = read_deployment_times(&[text]).unwrap().unwrap();
            assert_eq!(times.starts(), start);
            assert_eq!(start_time_of(start), times.start);
            assert_eq!(times.first_active_height(), 0);
        }
    }

    #[test]
    fn breaking_what_does_not_read_is_refused_by_its_part() {
        let malformed = "Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]";
        for (text, reason) in [
            ("testdummy:1", malformed),
            ("testdummy:1:2:3:4", malformed),
            ("testdummy:a:2", "Invalid nStartTime (a)"),
            ("testdummy:1:+2", "Invalid nTimeout (+2)"),
            ("testdummy:1:2:", "Invalid min_activation_height ()"),
            ("taproot:1:2", "Invalid deployment (taproot)"),
        ] {
            let refusal = read_deployment_times(&[text]).unwrap_err();
            assert_eq!(refusal.to_string(), reason);
        }
    }
}
