//! `enumeratesigners`: the hardware wallets connected.

use crate::external_signer::{SignerError, SignerProgram};
use crate::rpc::answers::{Answer, hex, list, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};

const ENUMERATESIGNERS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[list(
        "signers",
        &[object(
            "",
            &[&[
                hex(
                    "fingerprint",
                    "The first bytes of the hash of the master key.",
                ),
                text("name", "The kind of device."),
            ]],
            "",
        )],
        "Each device found.",
    )]],
    "",
)];

/// `enumeratesigners`.
pub const ENUMERATE_SIGNERS: MethodSpec = MethodSpec {
    name: "enumeratesigners",
    category: Category::Signer,
    params: &[],
    answers: ENUMERATESIGNERS_ANSWERS,
    summary: "Lists the devices that the program of -signer finds. Of several with the same key, the first is kept.",
    handler: enumeratesigners,
};

/// The refusal of a device, or of its program.
pub(crate) fn signer_refusal(error: &SignerError) -> RpcError {
    RpcError::new(RpcErrorCode::MiscError, &error.to_string())
}

/// The program of `-signer`.
pub(crate) fn signer_program<'scope>(
    scope: &CallScope<'scope>,
) -> Result<&'scope SignerProgram, SignerError> {
    let program = scope.context.signer_program.as_ref();
    program.ok_or(SignerError::NotConfigured)
}

fn enumeratesigners(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let program = signer_program(scope)
        .map_err(|error| RpcError::new(RpcErrorCode::MiscError, &format!("Error: {error}")))?;
    let signers = program.signers().map_err(|error| signer_refusal(&error))?;
    let mut listed = Vec::with_capacity(signers.len());
    for signer in signers {
        let mut entry = JsonObject::new();
        entry.push("fingerprint", Json::String(signer.fingerprint));
        entry.push("name", Json::String(signer.name));
        listed.push(Json::Object(entry));
    }
    let mut answer = JsonObject::new();
    answer.push("signers", Json::Array(listed));
    Ok(Json::Object(answer))
}
