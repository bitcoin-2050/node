//! The text format of Prometheus, version 0.0.4: for each measure its help, its type, then one line
//! a value.

use std::fmt::{Display, Write};

/// How a measure moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MeasureKind {
    /// Up and down.
    Gauge,
    /// Only up, from zero at each start.
    Counter,
}

impl MeasureKind {
    const fn name(self) -> &'static str {
        match self {
            MeasureKind::Gauge => "gauge",
            MeasureKind::Counter => "counter",
        }
    }
}

/// A measure: its name, without the prefix they all have, and what it says.
#[derive(Debug, Clone, Copy)]
pub(super) struct Measure {
    pub(super) name: &'static str,
    pub(super) kind: MeasureKind,
    pub(super) help: &'static str,
}

/// What every name starts with.
const PREFIX: &str = "bitcoin2050_";

/// The answer being written.
#[derive(Debug, Default)]
pub(super) struct MetricsText {
    text: String,
}

impl MetricsText {
    /// Writes `measure`, one value.
    pub(super) fn push(&mut self, measure: Measure, value: impl Display) {
        self.push_labelled(measure, [(String::new(), value)]);
    }

    /// Writes `measure`, one line for each value, told apart by its labels (`owner="mempool"`). The
    /// labels are the node's own words: none holds a character to escape.
    pub(super) fn push_labelled<Value: Display>(
        &mut self,
        measure: Measure,
        values: impl IntoIterator<Item = (String, Value)>,
    ) {
        let Measure { name, kind, help } = measure;
        self.push_line(format_args!("# HELP {PREFIX}{name} {help}"));
        self.push_line(format_args!("# TYPE {PREFIX}{name} {}", kind.name()));
        for (labels, value) in values {
            if labels.is_empty() {
                self.push_line(format_args!("{PREFIX}{name} {value}"));
            } else {
                self.push_line(format_args!("{PREFIX}{name}{{{labels}}} {value}"));
            }
        }
    }

    pub(super) fn into_text(self) -> String {
        self.text
    }

    fn push_line(&mut self, line: std::fmt::Arguments<'_>) {
        // Writing to a `String` cannot fail.
        writeln!(self.text, "{line}").ok();
    }
}

#[cfg(test)]
mod tests {
    use super::{Measure, MeasureKind, MetricsText};

    const PEERS: Measure = Measure {
        name: "peers",
        kind: MeasureKind::Gauge,
        help: "The peers connected.",
    };

    #[test]
    fn passing_a_measure_has_its_help_its_type_and_a_line_a_value() {
        let mut text = MetricsText::default();
        text.push(PEERS, 10);
        let by_direction = [("inbound", 1), ("outbound", 9)];
        text.push_labelled(
            PEERS,
            by_direction.map(|(direction, count)| (format!("direction=\"{direction}\""), count)),
        );
        assert_eq!(
            text.into_text(),
            "# HELP bitcoin2050_peers The peers connected.\n\
             # TYPE bitcoin2050_peers gauge\n\
             bitcoin2050_peers 10\n\
             # HELP bitcoin2050_peers The peers connected.\n\
             # TYPE bitcoin2050_peers gauge\n\
             bitcoin2050_peers{direction=\"inbound\"} 1\n\
             bitcoin2050_peers{direction=\"outbound\"} 9\n"
        );
    }
}
