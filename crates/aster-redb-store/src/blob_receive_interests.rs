//! Local receive policy, separate from Blob content and delivery subscriptions.

use super::*;

/// Maximum complete Blob receive-interest snapshot (the mesh selector bound).
pub const MAX_BLOB_RECEIVE_INTERESTS: usize = 256;

const INTERESTS: TableDefinition<u8, &[u8]> =
    TableDefinition::new("aster.blob-receive-interests.v1");

/// One exact topic/scope selected for receiving Blobs.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlobReceiveInterest {
    topic: Topic,
    scope: Scope,
}

impl BlobReceiveInterest {
    /// Selects an exact scope; descendant scopes are not implicit.
    pub const fn new(topic: Topic, scope: Scope) -> Self {
        Self { topic, scope }
    }

    /// Returns the selected topic.
    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    /// Returns the exact selected scope.
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }
}

impl Store {
    /// Reads the complete local receive policy. A fresh mission has an empty policy.
    pub fn blob_receive_interests(&self) -> Result<Vec<BlobReceiveInterest>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_mutable_transfer_cursor_mission_read(&read, authority)?;
        if read
            .list_multimap_tables()?
            .any(|table| table.name() == INTERESTS.name())
        {
            return Err(StoreError::BlobReceiveInterests("wrong table kind"));
        }
        if !read
            .list_tables()?
            .any(|table| table.name() == INTERESTS.name())
        {
            return Ok(Vec::new());
        }
        let table = read.open_table(INTERESTS)?;
        read_snapshot(&table, authority)
    }

    /// Replaces the entire local receive policy in one database transaction.
    ///
    /// This storage operation does not apply policy to running network tasks.
    /// The running node must serialize persistence with live application and
    /// cancellation before acknowledging its application-facing setter.
    pub fn replace_blob_receive_interests(
        &self,
        interests: &[BlobReceiveInterest],
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        if interests.len() > MAX_BLOB_RECEIVE_INTERESTS {
            return Err(StoreError::BlobReceiveInterests("too many interests"));
        }
        let mut interests = interests.to_vec();
        interests.sort_unstable();
        if interests.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(StoreError::BlobReceiveInterests("duplicate interest"));
        }
        let mut bytes = authority.to_vec();
        for interest in interests {
            for text in [interest.topic.as_str(), interest.scope.as_str()] {
                let length = u16::try_from(text.len())
                    .map_err(|_| StoreError::BlobReceiveInterests("field too long"))?;
                bytes.extend_from_slice(&length.to_be_bytes());
                bytes.extend_from_slice(text.as_bytes());
            }
        }
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        require_mutable_transfer_cursor_mission_write(&write, authority)?;
        if write
            .list_multimap_tables()?
            .any(|table| table.name() == INTERESTS.name())
        {
            return Err(StoreError::BlobReceiveInterests("wrong table kind"));
        }
        if write
            .list_tables()?
            .any(|table| table.name() == INTERESTS.name())
        {
            read_snapshot(&write.open_table(INTERESTS)?, authority)?;
        }
        write.open_table(INTERESTS)?.insert(0, bytes.as_slice())?;
        write.commit()?;
        Ok(())
    }
}

fn read_snapshot(
    table: &impl ReadableTable<u8, &'static [u8]>,
    authority: NodeId,
) -> Result<Vec<BlobReceiveInterest>, StoreError> {
    if table.len()? != 1 {
        return Err(StoreError::BlobReceiveInterests("expected one snapshot"));
    }
    let value = table
        .get(0)?
        .ok_or(StoreError::BlobReceiveInterests("missing snapshot"))?;
    decode(value.value(), authority)
}

fn decode(mut bytes: &[u8], authority: NodeId) -> Result<Vec<BlobReceiveInterest>, StoreError> {
    let invalid = || StoreError::BlobReceiveInterests("invalid snapshot");
    let bound = bytes.get(..32).ok_or_else(invalid)?;
    if bound != authority {
        return Err(StoreError::BlobReceiveInterests("mission binding differs"));
    }
    bytes = &bytes[32..];
    let mut interests = Vec::new();
    while !bytes.is_empty() {
        if interests.len() == MAX_BLOB_RECEIVE_INTERESTS {
            return Err(invalid());
        }
        let mut text = || {
            let prefix: [u8; 2] = bytes
                .get(..2)
                .ok_or_else(invalid)?
                .try_into()
                .map_err(|_| invalid())?;
            let length = usize::from(u16::from_be_bytes(prefix));
            let value = std::str::from_utf8(bytes.get(2..2 + length).ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
            bytes = &bytes[2 + length..];
            Ok::<_, StoreError>(value)
        };
        let topic = Topic::new(text()?).map_err(|_| invalid())?;
        let scope = Scope::new(text()?).map_err(|_| invalid())?;
        let interest = BlobReceiveInterest::new(topic, scope);
        if interests
            .last()
            .is_some_and(|previous| previous >= &interest)
        {
            return Err(invalid());
        }
        interests.push(interest);
    }
    Ok(interests)
}
