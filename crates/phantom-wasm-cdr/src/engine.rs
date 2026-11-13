//! Zero-JIT `wasmi` host engine.

use std::sync::OnceLock;

use phantom_mem::SecretVec;
use wasmi::{CompilationMode, Config, Engine, Linker, Module, Store, StoreLimitsBuilder};
use zeroize::Zeroize;

use crate::cdr::{
    CdrError, CdrKind, FUEL_BUDGET, MAX_IMAGE_DIMENSION, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES,
    MAX_WASM_MEMORY_BYTES,
};

const GUEST_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cdr_guest.wasm"));
const HEADER_LEN: usize = 13;
const MAGIC: &[u8; 4] = b"CDR1";
const ABI_VERSION: u32 = 1;
const HOST_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Immutable interpreter and eagerly translated module. The sandbox state
/// (`Store` + `Instance` + linear memory) is created fresh for every file.
static INTERPRETER: OnceLock<Option<(Engine, Module)>> = OnceLock::new();

fn interpreter() -> Result<&'static (Engine, Module), CdrError> {
    INTERPRETER
        .get_or_init(|| {
            let mut config = Config::default();
            config.consume_fuel(true);
            config.set_max_recursion_depth(256);
            config.compilation_mode(CompilationMode::Eager);
            let engine = Engine::new(&config);
            let module = Module::new(&engine, GUEST_WASM).ok()?;
            Some((engine, module))
        })
        .as_ref()
        .ok_or(CdrError::GuestLoadFailed)
}

/// Sanitised output. `payload` is zeroized on drop.
#[derive(Debug)]
pub struct CdrOutput {
    /// Original content class.
    pub kind: CdrKind,
    /// Image width (0 for text).
    pub width: u32,
    /// Image height (0 for text).
    pub height: u32,
    /// RGBA8 pixels or sanitised UTF-8 text.
    pub payload: SecretVec,
}

/// Stateless CDR engine. Every call creates a fresh interpreter and instance.
pub struct CdrEngine;

impl CdrEngine {
    /// Sanitises `input` in a fresh wasm interpreter instance.
    ///
    /// The interpreter runs on a dedicated large-stack thread so the host's
    /// test/runtime stack cannot be exhausted by deeply nested decoders.
    pub fn sanitize(input: &[u8], kind: CdrKind) -> Result<CdrOutput, CdrError> {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(HOST_STACK_BYTES)
                .spawn_scoped(scope, || sanitize_inner(input, kind))
                .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?
                .join()
                .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?
        })
    }
}

fn sanitize_inner(input: &[u8], kind: CdrKind) -> Result<CdrOutput, CdrError> {
    if input.is_empty() {
        return Err(CdrError::Malformed(kind.label()));
    }
    if input.len() > MAX_INPUT_BYTES {
        return Err(CdrError::InputTooLarge);
    }

    let (engine, module) = interpreter()?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_WASM_MEMORY_BYTES)
        .build();
    let mut store = Store::new(engine, limits);
    store.limiter(|limits| limits);
    store
        .set_fuel(FUEL_BUDGET)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;

    let linker = Linker::new(engine);
    let instance = linker
        .instantiate_and_start(&mut store, module)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;

    let abi_version = instance
        .get_typed_func::<(), u32>(&store, "phantom_abi_version")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let version = abi_version
        .call(&mut store, ())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if version != ABI_VERSION {
        return Err(CdrError::GuestLoadFailed);
    }

    let input_alloc = instance
        .get_typed_func::<u32, u32>(&store, "phantom_input_alloc")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let process = instance
        .get_typed_func::<u32, u32>(&store, "phantom_process")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let output_ptr = instance
        .get_typed_func::<(), u32>(&store, "phantom_output_ptr")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let output_len = instance
        .get_typed_func::<(), u32>(&store, "phantom_output_len")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let output_clear = instance
        .get_typed_func::<(), ()>(&store, "phantom_output_clear")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let input_clear = instance
        .get_typed_func::<(), ()>(&store, "phantom_input_clear")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let memory = instance
        .get_memory(&store, "memory")
        .ok_or(CdrError::GuestLoadFailed)?;

    let input_len = u32::try_from(input.len()).map_err(|_| CdrError::InputTooLarge)?;
    let input_pointer = input_alloc
        .call(&mut store, input_len)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if input_pointer == 0 {
        return Err(CdrError::SandboxTrapOrQuotaExceeded);
    }
    {
        let data = memory.data_mut(&mut store);
        let start = input_pointer as usize;
        let end = start
            .checked_add(input.len())
            .ok_or(CdrError::SandboxTrapOrQuotaExceeded)?;
        if end > data.len() {
            return Err(CdrError::SandboxTrapOrQuotaExceeded);
        }
        data[start..end].copy_from_slice(input);
    }

    let produced = process
        .call(&mut store, kind.code())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if produced == u32::MAX {
        let _ = input_clear.call(&mut store, ());
        let _ = output_clear.call(&mut store, ());
        return Err(CdrError::Malformed(kind.label()));
    }

    let pointer = output_ptr
        .call(&mut store, ())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    let length = output_len
        .call(&mut store, ())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if pointer == 0 || length != produced {
        let _ = output_clear.call(&mut store, ());
        return Err(CdrError::InvalidGuestResult);
    }
    let length = length as usize;
    if length > MAX_OUTPUT_BYTES {
        let _ = output_clear.call(&mut store, ());
        return Err(CdrError::OutputTooLarge);
    }

    let mut bytes = {
        let data = memory.data(&store);
        let start = pointer as usize;
        let end = start
            .checked_add(length)
            .ok_or(CdrError::SandboxTrapOrQuotaExceeded)?;
        if end > data.len() {
            let _ = output_clear.call(&mut store, ());
            return Err(CdrError::SandboxTrapOrQuotaExceeded);
        }
        data[start..end].to_vec()
    };

    let _ = output_clear.call(&mut store, ());
    let _ = input_clear.call(&mut store, ());
    let result = parse_output(&bytes, kind);
    bytes.zeroize();
    result
}

fn parse_output(bytes: &[u8], kind: CdrKind) -> Result<CdrOutput, CdrError> {
    if bytes.len() < HEADER_LEN || &bytes[..4] != MAGIC {
        return Err(CdrError::InvalidGuestResult);
    }
    let payload_kind = bytes[4];
    let width = u32::from_le_bytes(
        bytes[5..9]
            .try_into()
            .map_err(|_| CdrError::InvalidGuestResult)?,
    );
    let height = u32::from_le_bytes(
        bytes[9..13]
            .try_into()
            .map_err(|_| CdrError::InvalidGuestResult)?,
    );
    let payload = &bytes[HEADER_LEN..];

    match payload_kind {
        0 => {
            std::str::from_utf8(payload).map_err(|_| CdrError::InvalidUtf8)?;
            Ok(CdrOutput {
                kind: CdrKind::Text,
                width: 0,
                height: 0,
                payload: SecretVec::from_slice(payload)
                    .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?,
            })
        }
        1 => {
            if width == 0
                || height == 0
                || width > MAX_IMAGE_DIMENSION
                || height > MAX_IMAGE_DIMENSION
            {
                return Err(CdrError::ImageTooLarge);
            }
            let expected = usize::try_from(width)
                .map_err(|_| CdrError::ImageTooLarge)?
                .checked_mul(usize::try_from(height).map_err(|_| CdrError::ImageTooLarge)?)
                .and_then(|pixels| pixels.checked_mul(4))
                .ok_or(CdrError::ImageTooLarge)?;
            if payload.len() != expected {
                return Err(CdrError::InvalidGuestResult);
            }
            Ok(CdrOutput {
                kind,
                width,
                height,
                payload: SecretVec::from_slice(payload)
                    .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?,
            })
        }
        _ => Err(CdrError::InvalidGuestResult),
    }
}
