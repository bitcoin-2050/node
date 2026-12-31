//! The options object a call may end with: its members are read by name, and refused when unknown or
//! of another type.

use serde_json::{Map, Value};

use super::params::{int_of, integer_of, integer_out_of_range, type_error, wipe_texts};
use super::protocol::RpcError;
use super::strict_object::{Nulls, check_members};
use super::table::CallScope;

/// The options of one call.
#[derive(Debug, Clone, Default)]
pub(crate) struct CallOptions {
    members: Map<String, Value>,
}

/// A copy of what the call was given: its texts are wiped too.
impl Drop for CallOptions {
    fn drop(&mut self) {
        self.members.values_mut().for_each(wipe_texts);
    }
}

impl CallOptions {
    /// Those at `position`, none when it is absent.
    ///
    /// # Errors
    ///
    /// A type error for something else than an object.
    pub(crate) fn from_param(
        scope: &CallScope<'_>,
        position: usize,
    ) -> Result<CallOptions, RpcError> {
        match scope.params.get(position) {
            None => Ok(CallOptions::default()),
            Some(Value::Object(members)) => Ok(CallOptions {
                members: members.clone(),
            }),
            Some(other) => Err(type_error(other, "object")),
        }
    }

    /// Refuses a member that `expected` does not name or whose type is not the one it says.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`](super::protocol::RpcErrorCode::TypeError).
    pub(crate) fn check(&self, expected: &[(&str, &str)]) -> Result<(), RpcError> {
        let mut by_name = expected.to_vec();
        by_name.sort_unstable();
        check_members(&self.members, &by_name, Nulls::Allowed)
    }

    /// Whether the member is there, null or not.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.members.contains_key(name)
    }

    /// The member, `None` when absent or null.
    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        self.members.get(name).filter(|value| !value.is_null())
    }

    /// Gives the member a value.
    pub(crate) fn set(&mut self, name: &str, value: Value) {
        self.members.insert(name.to_owned(), value);
    }

    /// A boolean member; one that is there but null is refused, as anything that is no boolean.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`](super::protocol::RpcErrorCode::TypeError).
    pub(crate) fn bool(&self, name: &str) -> Result<Option<bool>, RpcError> {
        match self.members.get(name) {
            None => Ok(None),
            Some(Value::Bool(flag)) => Ok(Some(*flag)),
            Some(other) => Err(type_error(other, "bool")),
        }
    }

    /// A text member.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`](super::protocol::RpcErrorCode::TypeError).
    pub(crate) fn text(&self, name: &str) -> Result<Option<&str>, RpcError> {
        match self.members.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(other) => Err(type_error(other, "string")),
        }
    }

    /// An integer member of 32 bits.
    ///
    /// # Errors
    ///
    /// A type error, or "JSON integer out of range".
    pub(crate) fn integer(&self, name: &str) -> Result<Option<i32>, RpcError> {
        let Some(value) = self.members.get(name) else {
            return Ok(None);
        };
        let integer = int_of(value)?;
        i32::try_from(integer)
            .map(Some)
            .map_err(|_| integer_out_of_range())
    }

    /// An integer member of 32 bits without a sign.
    ///
    /// # Errors
    ///
    /// Those of [`CallOptions::integer`].
    pub(crate) fn unsigned(&self, name: &str) -> Result<Option<u32>, RpcError> {
        let Some(value) = self.members.get(name) else {
            return Ok(None);
        };
        u32::try_from(integer_of(value)?)
            .map(Some)
            .map_err(|_| integer_out_of_range())
    }
}
