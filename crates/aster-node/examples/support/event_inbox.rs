use std::error::Error;

use aster_node::application::EventItem;
use redb::{Database, Durability, ReadableTable, TableDefinition};

pub(super) const INBOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("inbox");

pub(super) fn import_into_inbox(
    inbox: &Database,
    event: &EventItem,
) -> Result<bool, Box<dyn Error + Send + Sync>> {
    let mut write = inbox.begin_write()?;
    write.set_durability(Durability::Immediate)?;
    {
        let mut messages = write.open_table(INBOX)?;
        let id = event.id.as_bytes().as_slice();
        if messages.get(id)?.is_some() {
            return Ok(false);
        }
        messages.insert(id, event.payload.as_slice())?;
    }
    write.commit()?;
    Ok(true)
}
