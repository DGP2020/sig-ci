//! CLI entrypoint for `sig-ci`.

use anyhow::Result;
use clap::Parser;
use sig_ci::cli::{Cli, Commands};
use sig_ci::runner::{benchmark, diff, gate, replay, validate};
use sig_ci::ui;

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Validate(args) => validate::run(&args),
        Commands::Replay(args) => replay::run(&args),
        Commands::Diff(args) => diff::run(&args),
        Commands::Gate(args) => gate::run(&args),
        Commands::Bench(args) => benchmark::run(&args),
        Commands::Ui(args) => ui::run(&args),
    }
}
