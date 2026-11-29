//! Witness generation with the ACVM, as `nargo execute` does it.
use std::io::Read;

use acvm::acir::brillig::ForeignCallResult;
use acvm::acir::circuit::Program;
use acvm::acir::native_types::WitnessStack;
use acvm::acir::SerializationFormat;
use acvm::pwg::{ACVMStatus, OpcodeResolutionError, ResolvedAssertionPayload, ACVM};
use acvm::FieldElement;
use base64::Engine;
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use flate2::read::GzDecoder;
use noirc_abi::input_parser::Format;
use noirc_abi::{Abi, AbiErrorType};
use serde::Deserialize;

/// The two fields of a compiled circuit (`target/<name>.json`) that proving needs.
#[derive(Deserialize)]
struct Artifact {
    abi: Abi,
    /// base64 of the gzipped ACIR program.
    bytecode: String,
}

pub(crate) struct Circuit {
    abi: Abi,
    program: Program<FieldElement>,
    /// The ACIR program exactly as nargo serialized it, uncompressed: what Barretenberg reads.
    pub(crate) bytecode: Vec<u8>,
}

impl Circuit {
    pub(crate) fn parse(circuit_json: &[u8]) -> Result<Self, String> {
        let artifact: Artifact =
            serde_json::from_slice(circuit_json).map_err(|e| format!("circuit JSON: {e}"))?;
        let gzipped = base64::engine::general_purpose::STANDARD
            .decode(&artifact.bytecode)
            .map_err(|e| format!("circuit bytecode: {e}"))?;
        let program =
            Program::deserialize_program(&gzipped).map_err(|e| format!("circuit bytecode: {e}"))?;
        Ok(Circuit {
            abi: artifact.abi,
            program,
            bytecode: gunzip(&gzipped)?,
        })
    }

    /// Runs the circuit on the inputs and returns the serialized witness stack, uncompressed.
    pub(crate) fn solve(&self, inputs_json: &str) -> Result<Vec<u8>, String> {
        let inputs = Format::Json
            .parse(inputs_json, &self.abi)
            .map_err(|e| format!("inputs: {e}"))?;
        let initial_witness = self
            .abi
            .encode(&inputs, None)
            .map_err(|e| format!("inputs: {e}"))?;

        // Barretenberg proves one circuit; a program with ACIR calls (#[fold]) would need one proof per function.
        let [main] = self.program.functions.as_slice() else {
            return Err("the program has more than one ACIR function".into());
        };
        let mut acvm = ACVM::new(
            &Bn254BlackBoxSolver,
            &main.opcodes,
            initial_witness,
            &self.program.unconstrained_functions,
            &main.assert_messages,
        );
        loop {
            match acvm.solve() {
                ACVMStatus::Solved => break,
                ACVMStatus::InProgress => unreachable!("solve() does not return while in progress"),
                ACVMStatus::Failure(error) => return Err(self.describe(&error)),
                // `print` is the only oracle a circuit of ours can contain, and nothing a circuit sees may reach
                // a log (R1), so it is answered with nothing. Any other oracle would need a host to ask.
                ACVMStatus::RequiresForeignCall(call) if call.function == "print" => {
                    acvm.resolve_pending_foreign_call(ForeignCallResult::default());
                }
                ACVMStatus::RequiresForeignCall(call) => {
                    return Err(format!("the circuit calls the oracle '{}'", call.function));
                }
                ACVMStatus::RequiresAcirCall(_) => {
                    return Err("the circuit calls another ACIR function".into());
                }
            }
        }
        let witness_stack = WitnessStack::from(acvm.finalize());
        // nargo's own writer, with its default format; it only offers the gzipped form.
        let gzipped = witness_stack
            .serialize_with_format(SerializationFormat::default())
            .map_err(|e| format!("witness: {e}"))?;
        gunzip(&gzipped)
    }

    /// The failure, with the circuit's own assertion message when it is a fixed text. The compiler keeps those
    /// in the ABI, under the selector the failed assertion carries.
    fn describe(&self, error: &OpcodeResolutionError<FieldElement>) -> String {
        let payload = match error {
            OpcodeResolutionError::UnsatisfiedConstrain { payload, .. }
            | OpcodeResolutionError::BrilligFunctionFailed { payload, .. } => payload.as_ref(),
            _ => None,
        };
        let reason = match payload {
            Some(ResolvedAssertionPayload::Raw(raw)) => {
                match self.abi.error_types.get(&raw.selector) {
                    Some(AbiErrorType::String { string }) => string.clone(),
                    _ => error.to_string(),
                }
            }
            _ => error.to_string(),
        };
        format!("the inputs do not satisfy the circuit: {reason}")
    }
}

fn gunzip(gzipped: &[u8]) -> Result<Vec<u8>, String> {
    let mut plain = Vec::new();
    GzDecoder::new(gzipped)
        .read_to_end(&mut plain)
        .map_err(|e| format!("gunzip: {e}"))?;
    Ok(plain)
}
