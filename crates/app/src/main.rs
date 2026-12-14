//! MuseCharm app crate stub.
//!
//! The wxWidgets UI (wxdragon, following BlindRadio) lands in a later slice.
//! This stub only proves the workspace builds and links the session crate.

fn main() {
    let commands = musecharm_session::link::allowed_command_names();
    println!("musecharm {} (foundation build; UI not yet built)", env!("CARGO_PKG_VERSION"));
    println!("registering only: {}", commands.join(", "));
}
