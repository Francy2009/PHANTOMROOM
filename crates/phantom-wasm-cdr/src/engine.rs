//! Zero-JIT `wasmi` host engine.

use std::sync::OnceLock;

use phantom_mem::SecretVec;
use wasmi::{
    CompilationMode, Config, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};
use zeroize::{Zeroize, Zeroizing};

use crate::cdr::{
    CdrError, CdrKind, DocumentKind, DOCUMENT_FUEL_BUDGET, FUEL_BUDGET,
    MAX_GUEST_LINEAR_MEMORY_BYTES, MAX_IMAGE_DIMENSION, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES,
};
use crate::limits::{HostBuffer, HostWorkingSet, WorkingSetReservation, GUEST_RESULT_HEADER_LEN};

const GUEST_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cdr_guest.wasm"));
const MAGIC: &[u8; 4] = b"CDR1";
const ABI_VERSION: u32 = 1;
const HOST_STACK_BYTES: usize = 32 * 1024 * 1024;
const WASM_PAGE_BYTES: u64 = 64 * 1024;
const GUEST_MEMORY_PAGES: u64 = MAX_GUEST_LINEAR_MEMORY_BYTES as u64 / WASM_PAGE_BYTES;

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
        on_a_large_stack(|| {
            let run = Run {
                code: kind.code(),
                label: kind.label(),
                output: kind,
                fuel: FUEL_BUDGET,
            };
            sanitize_inner(input, run)
        })
    }

    /// Takes the text out of a document, in a sandbox like that of
    /// [`Self::sanitize`]. The text is empty if the document has none.
    pub fn document_text(input: &[u8], kind: DocumentKind) -> Result<CdrOutput, CdrError> {
        on_a_large_stack(|| {
            let run = Run {
                code: kind.code(),
                label: kind.label(),
                output: CdrKind::Text,
                fuel: DOCUMENT_FUEL_BUDGET,
            };
            sanitize_inner(input, run)
        })
    }
}

/// What the guest is asked for.
#[derive(Clone, Copy)]
struct Run {
    /// Guest ABI discriminator.
    code: u32,
    /// Name of what goes in, for the errors.
    label: &'static str,
    /// Class of what comes out.
    output: CdrKind,
    /// How long it may take.
    fuel: u64,
}

fn on_a_large_stack(
    run: impl FnOnce() -> Result<CdrOutput, CdrError> + Send,
) -> Result<CdrOutput, CdrError> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(HOST_STACK_BYTES)
            .spawn_scoped(scope, run)
            .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?
            .join()
            .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?
    })
}

/// Host-owned input copy tied to its working-set reservation.
struct HostInput {
    // Field order ensures the bytes are wiped before the reservation is released.
    bytes: Zeroizing<Vec<u8>>,
    _reservation: WorkingSetReservation,
}

impl HostInput {
    fn new(input: &[u8], working_set: &HostWorkingSet) -> Result<Self, CdrError> {
        let reservation = working_set
            .reserve(HostBuffer::Input, input.len())
            .map_err(|_| CdrError::HostWorkingSetExceeded)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| CdrError::HostWorkingSetExceeded)?;
        bytes.extend_from_slice(input);
        Ok(Self {
            bytes,
            _reservation: reservation,
        })
    }
}

/// Host-owned output wire copy tied to its working-set reservation.
struct HostOutputWire {
    // Field order ensures the bytes are wiped before the reservation is released.
    bytes: Zeroizing<Vec<u8>>,
    _reservation: WorkingSetReservation,
}

/// Wipes every accessible byte of guest linear memory before its owner drops.
///
/// The fixed guest has one linear memory and no start function. The guard is
/// installed as soon as instantiation returns that memory, and therefore covers
/// every later error return and the successful path. Guest wire reservations
/// remain charged until after the wipe.
struct GuestMemoryWipe<'a> {
    memory: Memory,
    store: &'a mut Store<StoreLimits>,
    working_set: HostWorkingSet,
    input_wire: Option<WorkingSetReservation>,
    output_wire: Option<WorkingSetReservation>,
    wiped: bool,
}

impl<'a> GuestMemoryWipe<'a> {
    fn new(memory: Memory, store: &'a mut Store<StoreLimits>, working_set: HostWorkingSet) -> Self {
        Self {
            memory,
            store,
            working_set,
            input_wire: None,
            output_wire: None,
            wiped: false,
        }
    }

    fn store(&self) -> &Store<StoreLimits> {
        self.store
    }

    fn store_mut(&mut self) -> &mut Store<StoreLimits> {
        self.store
    }

    fn reserve_input_wire(&mut self, len: usize) -> Result<(), CdrError> {
        self.input_wire = Some(
            self.working_set
                .reserve(HostBuffer::GuestInputWire, len)
                .map_err(|_| CdrError::HostWorkingSetExceeded)?,
        );
        Ok(())
    }

    fn reserve_output_wire(&mut self, len: usize) -> Result<(), CdrError> {
        self.output_wire = Some(
            self.working_set
                .reserve(HostBuffer::GuestOutputWire, len)
                .map_err(|_| CdrError::HostWorkingSetExceeded)?,
        );
        Ok(())
    }

    fn wipe(&mut self) {
        if !self.wiped {
            let store = &mut *self.store;
            self.memory.data_mut(store).zeroize();
            self.wiped = true;
        }
    }
}

impl Drop for GuestMemoryWipe<'_> {
    fn drop(&mut self) {
        self.wipe();
        // Dropping the reservations after the wipe models the wire buffers'
        // lifetime: their storage remains charged until it is destroyed.
        self.input_wire = None;
        self.output_wire = None;
    }
}

fn verify_guest_memory(memory: Memory, store: &Store<StoreLimits>) -> Result<(), CdrError> {
    // A fixed initial and maximum size prevents relocation after secrets are written.
    if memory.size(store) != GUEST_MEMORY_PAGES {
        return Err(CdrError::GuestLoadFailed);
    }
    Ok(())
}

fn sanitize_inner(input: &[u8], run: Run) -> Result<CdrOutput, CdrError> {
    if input.is_empty() {
        return Err(CdrError::Malformed(run.label));
    }
    if input.len() > MAX_INPUT_BYTES {
        return Err(CdrError::InputTooLarge);
    }

    let working_set = HostWorkingSet::new();
    let input = HostInput::new(input, &working_set)?;
    let output = run_guest(input, run, &working_set)?;
    parse_output(&output.bytes, run.output, &working_set)
}

fn run_guest(
    input: HostInput,
    run: Run,
    working_set: &HostWorkingSet,
) -> Result<HostOutputWire, CdrError> {
    let (engine, module) = interpreter()?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_GUEST_LINEAR_MEMORY_BYTES)
        .build();
    let mut store = Store::new(engine, limits);
    store.limiter(|limits| limits);
    store
        .set_fuel(run.fuel)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;

    let linker = Linker::new(engine);
    let instance = linker
        .instantiate_and_start(&mut store, module)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    let memory = instance
        .get_memory(&store, "memory")
        .ok_or(CdrError::GuestLoadFailed)?;
    let mut wipe = GuestMemoryWipe::new(memory, &mut store, working_set.clone());
    verify_guest_memory(memory, wipe.store())?;

    let abi_version = instance
        .get_typed_func::<(), u32>(wipe.store(), "phantom_abi_version")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let version = abi_version
        .call(wipe.store_mut(), ())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if version != ABI_VERSION {
        return Err(CdrError::GuestLoadFailed);
    }

    let input_alloc = instance
        .get_typed_func::<u32, u32>(wipe.store(), "phantom_input_alloc")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let process = instance
        .get_typed_func::<u32, u32>(wipe.store(), "phantom_process")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let output_ptr = instance
        .get_typed_func::<(), u32>(wipe.store(), "phantom_output_ptr")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let output_len = instance
        .get_typed_func::<(), u32>(wipe.store(), "phantom_output_len")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let output_clear = instance
        .get_typed_func::<(), ()>(wipe.store(), "phantom_output_clear")
        .map_err(|_| CdrError::GuestLoadFailed)?;
    let input_clear = instance
        .get_typed_func::<(), ()>(wipe.store(), "phantom_input_clear")
        .map_err(|_| CdrError::GuestLoadFailed)?;

    let input_len = u32::try_from(input.bytes.len()).map_err(|_| CdrError::InputTooLarge)?;
    wipe.reserve_input_wire(input.bytes.len())?;
    let input_pointer = input_alloc
        .call(wipe.store_mut(), input_len)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if input_pointer == 0 {
        return Err(CdrError::SandboxTrapOrQuotaExceeded);
    }
    memory
        .write(
            wipe.store_mut(),
            input_pointer as usize,
            input.bytes.as_slice(),
        )
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;

    // The guest now owns a separate wire copy; release the host copy and its
    // accounting before the guest allocates any reconstructed output.
    drop(input);

    let produced = process
        .call(wipe.store_mut(), run.code)
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    // A successful guest call consumes and drops its input even on a decode error.
    wipe.input_wire = None;
    if produced == u32::MAX {
        return Err(CdrError::Malformed(run.label));
    }

    let pointer = output_ptr
        .call(wipe.store_mut(), ())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    let length = output_len
        .call(wipe.store_mut(), ())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;
    if pointer == 0 || length != produced {
        return Err(CdrError::InvalidGuestResult);
    }
    let length = usize::try_from(length).map_err(|_| CdrError::OutputTooLarge)?;
    if length > MAX_OUTPUT_BYTES {
        return Err(CdrError::OutputTooLarge);
    }

    wipe.reserve_output_wire(length)?;
    let reservation = working_set
        .reserve(HostBuffer::HostOutputWire, length)
        .map_err(|_| CdrError::HostWorkingSetExceeded)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| CdrError::HostWorkingSetExceeded)?;
    bytes.resize(length, 0);
    memory
        .read(wipe.store(), pointer as usize, bytes.as_mut_slice())
        .map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)?;

    // Explicit guest cleanup is best-effort; the full linear-memory wipe below
    // is authoritative even if these calls trap after fuel exhaustion.
    let _ = output_clear.call(wipe.store_mut(), ());
    let _ = input_clear.call(wipe.store_mut(), ());
    wipe.wipe();

    Ok(HostOutputWire {
        bytes,
        _reservation: reservation,
    })
}

fn parse_output(
    bytes: &[u8],
    kind: CdrKind,
    working_set: &HostWorkingSet,
) -> Result<CdrOutput, CdrError> {
    if bytes.len() < GUEST_RESULT_HEADER_LEN || &bytes[..4] != MAGIC {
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
    let payload = &bytes[GUEST_RESULT_HEADER_LEN..];

    match payload_kind {
        0 if kind == CdrKind::Text && width == 0 && height == 0 => {
            std::str::from_utf8(payload).map_err(|_| CdrError::InvalidUtf8)?;
            Ok(CdrOutput {
                kind: CdrKind::Text,
                width: 0,
                height: 0,
                payload: secret_payload(payload, working_set)?,
            })
        }
        1 if kind != CdrKind::Text => {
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
                payload: secret_payload(payload, working_set)?,
            })
        }
        _ => Err(CdrError::InvalidGuestResult),
    }
}

fn secret_payload(payload: &[u8], working_set: &HostWorkingSet) -> Result<SecretVec, CdrError> {
    let _reservation = working_set
        .reserve(HostBuffer::OutputPayload, payload.len())
        .map_err(|_| CdrError::HostWorkingSetExceeded)?;
    SecretVec::from_slice(payload).map_err(|_| CdrError::SandboxTrapOrQuotaExceeded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmi::Instance;

    // One memory, one page, exported as "memory". No imports or start function.
    const MEMORY_ONLY_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x05, 0x03, 0x01, 0x00, 0x01, // memory section
        0x07, 0x0a, 0x01, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // export
    ];

    fn envelope(payload_kind: u8, width: u32, height: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(GUEST_RESULT_HEADER_LEN + payload.len());
        bytes.extend_from_slice(MAGIC);
        bytes.push(payload_kind);
        bytes.extend_from_slice(&width.to_le_bytes());
        bytes.extend_from_slice(&height.to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn output_envelope_must_match_the_requested_content_kind() {
        let working_set = HostWorkingSet::new();
        let text = envelope(0, 0, 0, b"safe");
        parse_output(&text, CdrKind::Text, &working_set).expect("text envelope");
        assert!(matches!(
            parse_output(&text, CdrKind::Png, &working_set),
            Err(CdrError::InvalidGuestResult)
        ));

        let invalid_text = envelope(0, 1, 0, b"safe");
        assert!(matches!(
            parse_output(&invalid_text, CdrKind::Text, &working_set),
            Err(CdrError::InvalidGuestResult)
        ));

        let image = envelope(1, 1, 1, &[1, 2, 3, 4]);
        assert!(matches!(
            parse_output(&image, CdrKind::Text, &working_set),
            Err(CdrError::InvalidGuestResult)
        ));
        parse_output(&image, CdrKind::Png, &working_set).expect("image envelope");
    }

    fn memory_fixture() -> (Engine, Store<StoreLimits>, Instance, Memory) {
        let engine = Engine::default();
        let module = Module::new(&engine, MEMORY_ONLY_WASM).expect("valid memory-only module");
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_GUEST_LINEAR_MEMORY_BYTES)
            .build();
        let mut store = Store::new(&engine, limits);
        store.limiter(|limits| limits);
        let instance = Linker::new(&engine)
            .instantiate_and_start(&mut store, &module)
            .expect("instantiate memory-only module");
        let memory = instance
            .get_memory(&store, "memory")
            .expect("exported memory");
        (engine, store, instance, memory)
    }

    #[test]
    fn real_guest_memory_can_be_preallocated() {
        let (engine, module) = interpreter().expect("load guest");
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_GUEST_LINEAR_MEMORY_BYTES)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|limits| limits);
        let instance = Linker::new(engine)
            .instantiate_and_start(&mut store, module)
            .expect("instantiate guest");
        let memory = instance.get_memory(&store, "memory").expect("guest memory");

        verify_guest_memory(memory, &store).expect("fixed guest memory");
        assert_eq!(memory.size(&store), GUEST_MEMORY_PAGES);
        assert!(memory.grow(&mut store, 1).is_err());
    }

    #[test]
    fn memory_guard_wipes_every_accessible_byte_on_drop() {
        let (_engine, mut store, _instance, memory) = memory_fixture();
        memory
            .write(&mut store, 0, b"secret")
            .expect("write first byte");
        memory
            .write(&mut store, 65_530, b"secret")
            .expect("write last bytes");

        let working_set = HostWorkingSet::new();
        {
            let mut guard = GuestMemoryWipe::new(memory, &mut store, working_set.clone());
            guard.reserve_input_wire(6).expect("wire reservation");
            assert_eq!(working_set.used(), 6);
        }

        assert!(memory.data(&store).iter().all(|byte| *byte == 0));
        assert_eq!(working_set.used(), 0);
    }

    #[test]
    fn memory_guard_wipes_on_an_early_error_return() {
        let (_engine, mut store, _instance, memory) = memory_fixture();
        let result: Result<(), ()> = {
            let mut guard = GuestMemoryWipe::new(memory, &mut store, HostWorkingSet::new());
            memory
                .write(guard.store_mut(), 17, b"secret")
                .expect("write guest secret");
            Err(())
        };

        assert_eq!(result, Err(()));
        assert!(memory.data(&store).iter().all(|byte| *byte == 0));
    }
}
