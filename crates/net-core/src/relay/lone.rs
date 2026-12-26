use std::{net::SocketAddr, path::Path};

use super::{
    AddressRecord, MAX_BOOK_BYTES, RelayKey, RelaySecret, broken, decode_records, encode_records,
    read_file,
};
use crate::{
    error::{Error, Result},
    fs::{promote, stage},
};

pub(crate) fn lone_record(file: &Path, relay: RelayKey) -> Result<Option<AddressRecord>> {
    let Some(bytes) = read_file(file, MAX_BOOK_BYTES)? else {
        return Ok(None);
    };
    let records = decode_records(&bytes).map_err(|source| broken(file, source))?;
    Ok(records.into_iter().find(|held| held.relay() == relay))
}

pub(crate) fn sign_lone_record(
    file: &Path,
    secret: &RelaySecret,
    addresses: &[SocketAddr],
    now: u64,
) -> Result<Option<AddressRecord>> {
    let held = lone_record(file, secret.public())?;
    if held
        .as_ref()
        .is_some_and(|held| held.addresses() == addresses)
    {
        return Ok(None);
    }
    let seq = held.map_or(now, |held| now.max(held.seq().saturating_add(1)));
    let record = AddressRecord::sign(secret, seq, addresses)?;
    let bytes = encode_records(std::slice::from_ref(&record))?;
    stage(file, &bytes)
        .and_then(|tmp| promote(&tmp, file))
        .map_err(|source| Error::WriteFile {
            path: file.to_path_buf(),
            source,
        })?;
    Ok(Some(record))
}
