//! Reads `vectors.txt`, written by the independent `reference.py`.

/// Value of a text vector.
pub fn text(name: &str) -> &'static str {
    include_str!("vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or_else(|| panic!("no vector named {name}"))
}

/// Value of a hexadecimal vector.
pub fn bytes(name: &str) -> Vec<u8> {
    let (pairs, rest) = text(name).as_bytes().as_chunks::<2>();
    assert!(rest.is_empty(), "{name}: odd number of digits");
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ASCII");
            u8::from_str_radix(digits, 16).expect("hexadecimal")
        })
        .collect()
}

/// Value of a hexadecimal vector of known length.
pub fn array<const N: usize>(name: &str) -> [u8; N] {
    bytes(name)
        .try_into()
        .unwrap_or_else(|value: Vec<u8>| panic!("{name}: {} bytes instead of {N}", value.len()))
}
