// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgate`: thin, stateless, untrusted client of `pgated` (section 6.8).
//!
//! It never stores tokens, keys or secrets (INV-7), only talks to a
//! verified daemon (INV-8), and never accepts secret values as arguments
//! (D9, INV-9). Secrets go to stdout only; everything else to stderr.

mod client;
mod commands;
mod envfile;
mod envimport;
mod exit;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory as _, Parser, Subcommand, ValueHint};
use clap_complete::Shell;
use passgate_domain::naming;

#[derive(Parser)]
#[command(name = naming::CLI_BINARY, version, about = naming::TAGLINE)]
struct Cli {
    /// Daemon socket (default: ~/Library/Application Support/Passgate/pgated.sock).
    #[arg(long, env = "PASSGATE_SOCKET", global = true, value_hint = ValueHint::FilePath)]
    socket: Option<PathBuf>,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to Proton Pass (web login).
    Login,
    /// Log out and wipe local data, including the Secure Enclave key.
    Logout,
    /// Show daemon state. Reveals no item data.
    Status,
    /// Vault commands.
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Item commands.
    #[command(subcommand)]
    Item(ItemCmd),
    /// Print one field value to stdout.
    Get {
        /// pass://<vault>/<item>/<field>
        reference: String,
        /// Print a trailing newline.
        #[arg(long)]
        newline: bool,
    },
    /// Run a command with pass:// references in its environment resolved.
    Run {
        /// Env file with KEY=VALUE lines (values may be pass:// references).
        #[arg(long, value_hint = ValueHint::FilePath)]
        env_file: Option<PathBuf>,
        /// Command and arguments.
        #[arg(trailing_var_arg = true, required = true, value_hint = ValueHint::CommandWithArguments)]
        command: Vec<String>,
    },
    /// Fill {{ pass://... }} placeholders in a template.
    Inject {
        /// Template file (default: stdin).
        #[arg(short, long, value_hint = ValueHint::FilePath)]
        input: Option<PathBuf>,
        /// Output file, created with mode 0600 (default: stdout).
        #[arg(short, long, value_hint = ValueHint::FilePath)]
        output: Option<PathBuf>,
        /// Overwrite an existing output file.
        #[arg(long)]
        force: bool,
    },
    /// Env file commands.
    #[command(subcommand)]
    Env(EnvCmd),
    /// Policy commands.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Audit log commands.
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Print a shell completion script, e.g. `pgate completions zsh`.
    ///
    /// Completes commands and flags only, never vault or item names:
    /// listing those needs Touch ID.
    Completions {
        /// Shell to generate the script for.
        shell: Shell,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// List vaults.
    List,
}

#[derive(Subcommand)]
enum ItemCmd {
    /// List items.
    List {
        /// Only this vault.
        #[arg(long)]
        vault: Option<String>,
    },
    /// Show an item; secret fields masked unless --reveal.
    View {
        /// pass://<vault>/<item>
        reference: String,
        /// Only these fields (comma separated).
        #[arg(long, value_delimiter = ',')]
        fields: Option<Vec<String>>,
        /// Show secret values.
        #[arg(long)]
        reveal: bool,
    },
    /// Create an item. Secret values come from stdin only.
    Create {
        /// Vault.
        #[arg(long)]
        vault: String,
        /// Item type.
        #[arg(long = "type", value_enum, default_value = "login")]
        kind: commands::KindArg,
        /// Title.
        #[arg(long)]
        title: String,
        /// Username (login).
        #[arg(long)]
        username: Option<String>,
        /// URL (login).
        #[arg(long)]
        url: Option<String>,
        /// Read the password (login) or note text (note, custom) from stdin.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change fields: --set FIELD=- reads the value from stdin (one line per --set).
    Edit {
        /// pass://<vault>/<item>
        reference: String,
        /// FIELD=- (value from stdin; values are never accepted as arguments).
        #[arg(long = "set", required = true)]
        set: Vec<String>,
    },
    /// Delete (trash) an item.
    Delete {
        /// pass://<vault>/<item>
        reference: String,
    },
}

#[derive(Subcommand)]
enum EnvCmd {
    /// Move values from an env file into one new item, then rewrite the file
    /// with pass:// references. Interactive: pick the values in a checklist,
    /// approve once with Touch ID. Keeps a git-ignored backup of the original.
    Import {
        /// Env file with KEY=VALUE lines, rewritten in place.
        #[arg(value_hint = ValueHint::FilePath)]
        file: PathBuf,
        /// Vault for the new item.
        #[arg(long)]
        vault: String,
        /// Item title (default: "<directory name> <file name>").
        #[arg(long)]
        title: Option<String>,
        /// Item type; the values become hidden fields.
        #[arg(long = "type", value_enum, default_value = "custom")]
        kind: commands::KindArg,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Show the policy.
    Show,
    /// Change a setting: grant-ttl <0..300>, allow-run <true|false>, allow-writes <true|false>,
    /// prompt-sound <Name|off>, prompt-sound-repeat <0|5..55>.
    Set {
        /// Setting name.
        name: String,
        /// New value.
        value: String,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Show the last audit records (needs approval).
    Tail {
        /// Number of records.
        #[arg(short, default_value_t = 50)]
        n: u32,
    },
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { exit::USAGE } else { exit::OK });
        }
    };
    // Needs no daemon: answer before setting up the runtime.
    if let Command::Completions { shell } = cli.command {
        clap_complete::generate(shell, &mut Cli::command(), naming::CLI_BINARY, &mut std::io::stdout());
        return ExitCode::from(exit::OK);
    }
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pgate: {e}");
            return ExitCode::from(exit::ERROR);
        }
    };
    match rt.block_on(commands::run(cli)) {
        Ok(()) => ExitCode::from(exit::OK),
        Err(f) => {
            eprintln!("pgate: {}", f.message);
            ExitCode::from(f.code)
        }
    }
}
