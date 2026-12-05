//! Local Web UI server and embedded accessible workbench for `sig-ci`.

pub mod server;

use crate::cli::UiArgs;
use anyhow::Result;

/// Starts the local Web UI HTTP server and optionally opens the default browser.
pub fn run(args: &UiArgs) -> Result<()> {
    server::serve(args)
}
