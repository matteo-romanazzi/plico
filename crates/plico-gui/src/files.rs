//! What can be done to the plicos and folders in a vault. The work is the
//! core's; showing something in the file manager is the window's.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

use tauri::State;
use zeroize::Zeroizing;

use crate::access::Access;
use crate::stamp::{Passwords, sealed_names};
use crate::{WRITING, background, reader};

#[tauri::command]
pub fn new_folder(access: State<'_, Access>, folder: PathBuf, name: String) -> Result<(), String> {
    access.listable(&folder)?;
    plico_core::create_folder(&folder, &name)
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Renames a file or folder. Not for a hidden name, which is inside the file.
#[tauri::command]
pub fn rename_entry(access: State<'_, Access>, path: PathBuf, name: String) -> Result<(), String> {
    access.changeable(&path)?;
    plico_core::rename(&path, &name)
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Replaces the name inside a hidden plico. Its file keeps the random one.
#[tauri::command]
pub async fn rename_hidden(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    path: PathBuf,
    name: String,
    number: u32,
) -> Result<(), String> {
    let password = passwords.get(number).ok_or("Type the password again.")?;
    access.changeable(&path)?;
    WRITING.fetch_add(1, Ordering::SeqCst);
    let result = background(move || {
        plico_core::replace_with(&path, |out| {
            // Opened here, so that it is closed before it is replaced.
            let old = reader(&path).map_err(plico_core::Error::Io)?;
            plico_core::write_renamed(old, &password, &name, out)
        })
        .map_err(|e| e.to_string())
    })
    .await;
    WRITING.fetch_sub(1, Ordering::SeqCst);
    result
}

/// Seals a plico's name inside it and gives its file a random one, which is
/// returned. It is rewritten where it is and then renamed, so no copy is left
/// under the old name.
#[tauri::command]
pub async fn hide_name(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    path: PathBuf,
    number: u32,
) -> Result<String, String> {
    let password = passwords.get(number).ok_or("Type the password again.")?;
    access.changeable(&path)?;
    WRITING.fetch_add(1, Ordering::SeqCst);
    let result = background(move || {
        let folder = path.parent().ok_or("the plico is in no folder")?;
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("the plico has no usable name")?;
        let neighbours: Vec<Vec<u8>> = sealed_names(folder)?
            .into_iter()
            .map(|(_, sealed)| sealed)
            .collect();
        let random = plico_core::random_file_name().map_err(|e| e.to_string())?;
        plico_core::replace_with(&path, |out| {
            // Opened here, so that it is closed before it is replaced.
            let old = reader(&path).map_err(plico_core::Error::Io)?;
            plico_core::write_hidden(old, &password, name, &neighbours, out)
        })
        .map_err(|e| e.to_string())?;
        plico_core::rename(&path, &random).map_err(|e| e.to_string())?;
        Ok(random)
    })
    .await;
    WRITING.fetch_sub(1, Ordering::SeqCst);
    result
}

/// Deletes a plico for good, if the password is its own.
#[tauri::command]
pub async fn delete_plico(
    access: State<'_, Access>,
    path: PathBuf,
    password: String,
) -> Result<(), String> {
    let password = Zeroizing::new(password);
    access.changeable(&path)?;
    background(move || {
        if !path.is_file() {
            return Err("There is no such plico.".into());
        }
        // Closed before the file is deleted.
        plico_core::check_password(reader(&path)?, &password).map_err(|e| e.to_string())?;
        plico_core::delete(&path).map_err(|e| e.to_string())
    })
    .await
}

/// Whether a folder holds plicos, and so cannot be deleted.
#[tauri::command]
pub async fn holds_plicos(access: State<'_, Access>, path: PathBuf) -> Result<bool, String> {
    access.changeable(&path)?;
    background(move || plico_core::holds_bundles(&path).map_err(|e| e.to_string())).await
}

/// Deletes a folder and all in it for good. `name` is the folder's, typed by
/// the user to say they mean it.
#[tauri::command]
pub async fn delete_folder(
    access: State<'_, Access>,
    path: PathBuf,
    name: String,
) -> Result<(), String> {
    access.changeable(&path)?;
    background(move || {
        if !path.is_dir() || path.file_name() != Some(name.as_ref()) {
            return Err("That is not the folder's name.".into());
        }
        plico_core::delete(&path).map_err(|e| e.to_string())
    })
    .await
}

/// Opens the file manager with `path` picked out.
#[tauri::command]
pub fn show_in_folder(access: State<'_, Access>, path: PathBuf) -> Result<(), String> {
    access.listable(&path)?;
    reveal(&path).map_err(|e| format!("cannot open the file manager: {e}"))
}

#[cfg(windows)]
fn reveal(path: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;

    // Explorer wants backslashes only, and its own kind of quoting.
    let path: PathBuf = path.components().collect();
    // By its full path: by name alone, one planted beside this program would
    // be started instead.
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Command::new(PathBuf::from(windows).join("explorer.exe"))
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn()
        .map(drop)
}

#[cfg(target_os = "macos")]
fn reveal(path: &Path) -> std::io::Result<()> {
    Command::new("open").arg("-R").arg(path).spawn().map(drop)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn reveal(path: &Path) -> std::io::Result<()> {
    // No common way to pick a file out: open the folder it is in.
    let folder = path.parent().unwrap_or(path);
    Command::new("xdg-open").arg(folder).spawn().map(drop)
}
