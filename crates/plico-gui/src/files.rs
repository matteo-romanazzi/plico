//! What can be done to the plicos and folders in a vault. The work is the
//! core's; showing something in the file manager is the window's.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

use tauri::State;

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

/// Moves a plico, or a folder and all in it, to the Recycle Bin.
#[tauri::command]
pub async fn delete_entry(access: State<'_, Access>, path: PathBuf) -> Result<(), String> {
    access.changeable(&path)?;
    background(move || plico_core::recycle(&path).map_err(|e| e.to_string())).await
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
    Command::new("explorer")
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
