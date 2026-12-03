use crate::{Error, cli::NodeCommand};

#[cfg(unix)]
mod init;

pub(crate) fn run(command: NodeCommand) -> Result<(), Error> {
    match command {
        NodeCommand::Init(args) => {
            #[cfg(unix)]
            {
                println!("{}", init::init(&args.state, args.force)?);
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = args;
                Err("private node initialization requires Unix".into())
            }
        }
    }
}
