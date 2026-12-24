//! Plico: timestamps files with RFC 3161, packs them as an ASiC-S container,
//! encrypts it with age and bundles it with a plaintext copy of the token. Every
//! part is an existing standard format.
//!
//! Every feature lives here, including the network calls. A client (command
//! line, GUI, mobile app) only collects input and shows results:
//!
//! - [`stamp`] or [`stamp_note`] makes a bundle (goes online);
//! - [`check`] checks the postmark outside one, without the password (offline);
//! - [`verify`] opens one and checks everything, and [`extract`] also writes
//!   the files out (offline);
//! - [`upgrade`] fetches newer revocation evidence (goes online);
//! - [`share_proof`] takes the files and timestamp out of the encryption, to
//!   hand to someone (offline);
//! - [`verify_proof`] checks what was handed over, without a password;
//! - a bundle's name can be hidden: save it as [`random_file_name`], keep the
//!   real one inside with [`seal_name`], and read it back with [`sealed_name`]
//!   and [`reveal_names`] (offline);
//! - [`PROVIDERS`] lists timestamp authorities the user can choose from.
//!
//! Files are read and written as streams, never loaded whole, so their size is
//! not limited by memory. Nothing takes a path: files come in as names and
//! readers, and bundles as readers and writers. Clients with file paths save
//! with [`write_new`], [`replace_with`] and [`extract`].

mod asic;
mod bundle;
mod error;
mod names;
mod net;
mod ocsp;
mod ops;
mod package;
mod proof;
mod providers;
mod random;
mod report;
mod seal;
mod sha256;
mod storage;
mod timestamp;
mod trust;
mod verify;

pub use error::Error;
pub use names::{random_file_name, reveal_names, seal_name};
pub use ocsp::Revocation;
pub use ops::{
    Certificate, Checked, Postmark, StampConfig, StampRevocation, Stamped, StoredRevocation,
    Upgrade, UpgradeRevocation, check, check_note, check_password, default_bundle_name, extract,
    sealed_name, stamp, stamp_note, upgrade, verify, write_hidden, write_renamed, write_upgraded,
};
pub use package::{FileInfo, InputFile};
pub use proof::{extract_proof, read_file, read_proof_file, share_proof, verify_proof};
pub use providers::{PROVIDERS, PROVIDERS_CHECKED, Provider};
#[cfg(feature = "recycle")]
pub use storage::recycle;
pub use storage::{
    create_folder, ensure_absent, rename, replace, replace_with, save_new, write_new,
};
pub use trust::Trust;
