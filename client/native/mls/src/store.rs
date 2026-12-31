//! Opaque OpenMLS state for handoff under a trusted claim only.
//! The independently hardware-protected OS vault must seal this state,
//! compare-and-swap updates, and invalidate it on revocation. Restore only
//! authenticated vault contents. Never expose state to the network, UI or Debug.

use crate::{Denied, Result};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use zeroize::Zeroizing;

const HEADER: &[u8; 8] = b"UTMLS\0\0\x01";
const MAX_ENTRIES: usize = 8192;
const MAX_KEY: usize = 8192;
const MAX_VALUE: usize = 8 * 1024 * 1024;
const MAX_TOTAL: usize = 16 * 1024 * 1024;

fn check_length(length: usize, limit: usize) -> Result<()> {
    if (1..=limit).contains(&length) {
        Ok(())
    } else {
        Err(Denied)
    }
}

fn write_length(output: &mut Vec<u8>, length: usize) -> Result<()> {
    let length = u32::try_from(length).map_err(|_| Denied)?;
    output.extend_from_slice(&length.to_be_bytes());
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8]> {
    let (field, rest) = input.split_at_checked(length).ok_or(Denied)?;
    *input = rest;
    Ok(field)
}

fn read_length(input: &mut &[u8], limit: usize) -> Result<usize> {
    let field: [u8; 4] = take(input, 4)?.try_into().map_err(|_| Denied)?;
    let length = usize::try_from(u32::from_be_bytes(field)).map_err(|_| Denied)?;
    check_length(length, limit)?;
    Ok(length)
}

pub(crate) fn snapshot(provider: &OpenMlsRustCrypto) -> Result<Zeroizing<Vec<u8>>> {
    let values = provider.storage().values.read().map_err(|_| Denied)?;
    check_length(values.len(), MAX_ENTRIES)?;

    let mut entries: Vec<(&[u8], &[u8])> = Vec::new();
    entries.try_reserve_exact(values.len()).map_err(|_| Denied)?;
    let mut size = HEADER.len().checked_add(4).ok_or(Denied)?;
    for (key, value) in values.iter() {
        check_length(key.len(), MAX_KEY)?;
        check_length(value.len(), MAX_VALUE)?;
        size = size
            .checked_add(8)
            .and_then(|n| n.checked_add(key.len()))
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_TOTAL)
            .ok_or(Denied)?;
        entries.push((key.as_slice(), value.as_slice()));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut output = Zeroizing::new(Vec::new());
    output.try_reserve_exact(size).map_err(|_| Denied)?;
    output.extend_from_slice(HEADER);
    write_length(&mut output, entries.len())?;
    for (key, value) in entries {
        write_length(&mut output, key.len())?;
        output.extend_from_slice(key);
        write_length(&mut output, value.len())?;
        output.extend_from_slice(value);
    }
    Ok(output)
}

pub(crate) fn restore(provider: &OpenMlsRustCrypto, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_TOTAL {
        return Err(Denied);
    }
    let mut input = bytes.strip_prefix(HEADER).ok_or(Denied)?;
    let count = read_length(&mut input, MAX_ENTRIES)?;
    let mut entries: Vec<(&[u8], &[u8])> = Vec::new();
    entries.try_reserve_exact(count).map_err(|_| Denied)?;
    for _ in 0..count {
        let key_length = read_length(&mut input, MAX_KEY)?;
        let key = take(&mut input, key_length)?;
        if entries.last().is_some_and(|entry| entry.0 >= key) {
            return Err(Denied);
        }
        let value_length = read_length(&mut input, MAX_VALUE)?;
        let value = take(&mut input, value_length)?;
        entries.push((key, value));
    }
    if !input.is_empty() {
        return Err(Denied);
    }

    let mut values = provider.storage().values.write().map_err(|_| Denied)?;
    if !values.is_empty() {
        return Err(Denied);
    }
    values.try_reserve(count).map_err(|_| Denied)?;
    let mut owned: Vec<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> = Vec::new();
    owned.try_reserve_exact(count).map_err(|_| Denied)?;
    for (key, value) in entries {
        let mut stored_key = Zeroizing::new(Vec::new());
        let mut stored_value = Zeroizing::new(Vec::new());
        stored_key.try_reserve_exact(key.len()).map_err(|_| Denied)?;
        stored_value
            .try_reserve_exact(value.len())
            .map_err(|_| Denied)?;
        stored_key.extend_from_slice(key);
        stored_value.extend_from_slice(value);
        owned.push((stored_key, stored_value));
    }
    for (mut key, mut value) in owned {
        values.insert(std::mem::take(&mut *key), std::mem::take(&mut *value));
    }
    Ok(())
}
