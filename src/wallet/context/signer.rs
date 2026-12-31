//! A wallet whose keys are in a device: made of the descriptors that the device gives.

use super::{CreateWalletRequest, WalletContext, WalletContextError};
use crate::external_signer::SignerDescriptors;
use crate::wallet::descriptor::{ChecksumRequirement, Descriptor, parse};
use crate::wallet::model::SignerDescriptor;

impl WalletContext {
    /// [`WalletContext::create_wallet`], of a wallet that watches the addresses of `given` and has their
    /// device sign.
    ///
    /// # Errors
    ///
    /// [`WalletContextError`]: a descriptor that does not read, before anything is written.
    pub fn create_signer_wallet(
        &self,
        request: &CreateWalletRequest<'_>,
        given: &SignerDescriptors,
    ) -> Result<Vec<String>, WalletContextError> {
        let mut descriptors = Vec::new();
        for (texts, is_internal) in [(&given.receive, false), (&given.internal, true)] {
            for text in texts {
                let descriptor = self.read_signer_descriptor(text)?;
                // One that gives no address, as a public key alone, is of no use here.
                if let Some(output_type) = descriptor.output_type() {
                    descriptors.push(SignerDescriptor {
                        descriptor,
                        output_type,
                        is_internal,
                    });
                }
            }
        }
        self.create_wallet_with(request, Some(descriptors))
    }

    fn read_signer_descriptor(&self, text: &str) -> Result<Descriptor, WalletContextError> {
        let invalid = |why: &str| {
            WalletContextError::Signer(format!(
                "SetupDescriptorScriptPubKeyMans: Invalid descriptor \"{text}\" ({why})"
            ))
        };
        let parsed = parse(text, self.chain, ChecksumRequirement::Optional)
            .map_err(|error| invalid(&error.message))?;
        let first = parsed.descriptors.into_iter().next();
        first.ok_or_else(|| invalid("it is empty"))
    }
}
