//! Desktop window for `plico-core`. The screens are in `ui/`; this side does
//! what a web page cannot.
//!
//! Work in progress: stamping, opening, sharing a proof and checking one work on
//! real files. An unstamped plico lives only in memory.

// A released build opens no console window on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod access;
mod files;
mod settings;
mod stamp;

use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::UNIX_EPOCH;

use access::Access;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use plico_core::Trust;
use serde::Serialize;
use settings::Settings;
use stamp::Passwords;
use tauri::{DragDropEvent, Manager, State, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::{DialogExt, FilePath, MessageDialogButtons};
use zeroize::Zeroizing;

/// Largest picture that goes into a note.
const MAX_IMAGE: u64 = 20 << 20;

const PICTURES: [&str; 5] = ["png", "jpg", "jpeg", "gif", "webp"];

#[derive(Serialize)]
struct Authority {
    name: &'static str,
    url: &'static str,
    revocation: &'static str,
    limit: Option<&'static str>,
}

#[derive(Serialize)]
struct Authorities {
    checked: &'static str,
    list: Vec<Authority>,
}

#[tauri::command]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[tauri::command]
fn authorities() -> Authorities {
    Authorities {
        checked: plico_core::PROVIDERS_CHECKED,
        list: plico_core::PROVIDERS
            .iter()
            .map(|provider| Authority {
                name: provider.name,
                url: provider.url,
                revocation: provider.revocation,
                limit: provider.limit,
            })
            .collect(),
    }
}

#[derive(Serialize)]
struct Listed {
    name: String,
    /// Whether the real name is inside, for a password to read.
    hidden: bool,
    /// When the file last changed, in milliseconds since 1970.
    modified: Option<u128>,
}

#[derive(Serialize)]
struct Folder {
    /// Subfolders by name, without hidden ones.
    folders: Vec<String>,
    /// Newest first.
    bundles: Vec<Listed>,
}

impl Folder {
    /// The names of the plicos, newest first.
    fn bundles(&self) -> impl Iterator<Item = &str> {
        self.bundles.iter().map(|listed| listed.name.as_str())
    }
}

/// What is directly inside `folder`, which must be in a vault.
#[tauri::command]
fn list_folder(access: State<'_, Access>, folder: PathBuf) -> Result<Folder, String> {
    access.listable(&folder)?;
    contents(&folder)
}

fn contents(folder: &Path) -> Result<Folder, String> {
    let entries = fs::read_dir(folder).map_err(|e| format!("cannot read the folder: {e}"))?;
    let (directories, others): (Vec<_>, Vec<_>) = entries
        .filter_map(Result::ok)
        .partition(|entry| entry.path().is_dir());
    let mut folders: Vec<String> = directories
        .iter()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .collect();
    folders.sort_by_key(|name| name.to_lowercase());
    let mut bundles: Vec<Listed> = others
        .into_iter()
        .filter(|entry| {
            let path = entry.path();
            path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("plico"))
        })
        .map(|entry| Listed {
            name: entry.file_name().to_string_lossy().into_owned(),
            hidden: stamp::sealed_name(&entry.path()).is_some(),
            modified: entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|since| since.as_millis()),
        })
        .collect();
    bundles.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(Folder { folders, bundles })
}

/// Jobs that are writing a file. The window stays open until they end, so that
/// no half-written file is left behind.
static WRITING: AtomicUsize = AtomicUsize::new(0);

/// How many plicos exist only in memory, as the page last said.
static UNSAVED: AtomicUsize = AtomicUsize::new(0);

#[tauri::command]
fn set_unsaved(count: usize) {
    UNSAVED.store(count, Ordering::SeqCst);
}

/// Checks the bundle and writes its proof to `output`, which must not exist.
fn write_proof(
    bundle: &Path,
    password: &str,
    roots: Option<&Path>,
    output: &Path,
) -> Result<String, String> {
    let trust = trust_of(roots)?;
    let name = bundle
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or("the bundle has no usable name")?;
    if output.exists() {
        return Err("There is already a file with that name. Choose another.".into());
    }
    let file =
        fs::File::open(bundle).map_err(|e| format!("cannot read {}: {e}", bundle.display()))?;
    let checked = plico_core::write_new(output, |out| {
        plico_core::share_proof(BufReader::new(file), password, &trust, name, out)
    })
    .map_err(|e| e.to_string())?;
    Ok(checked.time)
}

/// Returns the time the proof is for.
#[tauri::command]
async fn share_proof(
    access: State<'_, Access>,
    bundle: PathBuf,
    password: String,
    roots: Option<PathBuf>,
    output: PathBuf,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
    access.readable(&bundle)?;
    allowed_roots(&access, roots.as_deref())?;
    access.writable_file(&output)?;
    WRITING.fetch_add(1, Ordering::SeqCst);
    let result = tauri::async_runtime::spawn_blocking(move || {
        write_proof(&bundle, &password, roots.as_deref(), &output)
    })
    .await;
    WRITING.fetch_sub(1, Ordering::SeqCst);
    result.map_err(|e| e.to_string())?
}

/// Largest file of a proof that is shown in the window.
const MAX_PREVIEW: u64 = 64 << 20;

fn trust_of(roots: Option<&Path>) -> Result<Trust, String> {
    Ok(match roots {
        Some(path) => Trust::Roots(
            fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?,
        ),
        None => Trust::System,
    })
}

fn allowed_roots(access: &Access, roots: Option<&Path>) -> Result<(), String> {
    roots.map_or(Ok(()), |path| access.readable(path))
}

fn reader(path: &Path) -> Result<BufReader<fs::File>, String> {
    let file = fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(BufReader::new(file))
}

#[derive(Serialize)]
struct ProofFile {
    name: String,
    size: u64,
}

#[derive(Serialize)]
struct Proof {
    time: String,
    /// Why the timestamp must not be trusted, if it must not.
    problem: Option<String>,
    files: Vec<ProofFile>,
    /// The core's standard summary.
    report: String,
}

fn proof_of(checked: plico_core::Checked) -> Proof {
    Proof {
        problem: checked.problem(),
        report: checked.to_string(),
        time: checked.time,
        files: checked
            .files
            .into_iter()
            .map(|file| ProofFile {
                name: file.name,
                size: file.size,
            })
            .collect(),
    }
}

/// Runs what reads a whole proof off the window's thread.
async fn background<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn check_proof(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    proof: PathBuf,
    roots: Option<PathBuf>,
    number: Option<u32>,
) -> Result<Proof, String> {
    let password = password_of(&passwords, number)?;
    access.readable(&proof)?;
    allowed_roots(&access, roots.as_deref())?;
    background(move || {
        let trust = trust_of(roots.as_deref())?;
        let input = reader(&proof)?;
        match &password {
            Some(password) => plico_core::verify(input, password, &trust),
            None => plico_core::verify_proof(input, &trust),
        }
        .map(proof_of)
        .map_err(|e| e.to_string())
    })
    .await
}

#[derive(Serialize)]
struct Postmark {
    time: String,
    problem: Option<String>,
    report: String,
}

/// What a plico shows without its password: the timestamp, not the files.
#[tauri::command]
async fn check_postmark(
    access: State<'_, Access>,
    plico: PathBuf,
    roots: Option<PathBuf>,
) -> Result<Postmark, String> {
    access.readable(&plico)?;
    allowed_roots(&access, roots.as_deref())?;
    background(move || {
        let trust = trust_of(roots.as_deref())?;
        plico_core::check(reader(&plico)?, &trust)
            .map(|found| Postmark {
                problem: found.problem(),
                report: found.to_string(),
                time: found.time,
            })
            .map_err(|e| e.to_string())
    })
    .await
}

/// The password held for a plico, if one is meant. A proof needs none.
fn password_of(
    passwords: &Passwords,
    number: Option<u32>,
) -> Result<Option<Zeroizing<String>>, String> {
    number
        .map(|number| {
            passwords
                .get(number)
                .ok_or_else(|| "Type the password again.".to_owned())
        })
        .transpose()
}

/// The bytes of one file of a proof or plico, for showing it. Nothing goes to disk.
#[tauri::command]
async fn proof_file(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    proof: PathBuf,
    roots: Option<PathBuf>,
    index: usize,
    number: Option<u32>,
) -> Result<tauri::ipc::Response, String> {
    let password = password_of(&passwords, number)?;
    access.readable(&proof)?;
    allowed_roots(&access, roots.as_deref())?;
    background(move || {
        let trust = trust_of(roots.as_deref())?;
        let input = reader(&proof)?;
        match &password {
            Some(password) => plico_core::read_file(input, password, &trust, index, MAX_PREVIEW),
            None => plico_core::read_proof_file(input, &trust, index, MAX_PREVIEW),
        }
        .map(tauri::ipc::Response::new)
        .map_err(|e| e.to_string())
    })
    .await
}

/// Returns how many files were written.
#[tauri::command]
async fn save_proof_files(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    proof: PathBuf,
    roots: Option<PathBuf>,
    folder: PathBuf,
    number: Option<u32>,
) -> Result<usize, String> {
    let password = password_of(&passwords, number)?;
    access.readable(&proof)?;
    allowed_roots(&access, roots.as_deref())?;
    access.writable_folder(&folder)?;
    WRITING.fetch_add(1, Ordering::SeqCst);
    let result = background(move || {
        let trust = trust_of(roots.as_deref())?;
        let input = reader(&proof)?;
        match &password {
            Some(password) => plico_core::extract(input, password, &trust, &folder),
            None => plico_core::extract_proof(input, &trust, &folder),
        }
        .map(|(_, written)| written.len())
        .map_err(|e| e.to_string())
    })
    .await;
    WRITING.fetch_sub(1, Ordering::SeqCst);
    result
}

/// The picture at `path` as a `data:` URL, which the editor can hold.
#[tauri::command]
fn read_image(access: State<'_, Access>, path: PathBuf) -> Result<String, String> {
    access.readable(&path)?;
    data_url(&path)
}

fn data_url(path: &Path) -> Result<String, String> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    let kind = match extension.as_deref() {
        Some("png") => "png",
        Some("jpg" | "jpeg") => "jpeg",
        Some("gif") => "gif",
        Some("webp") => "webp",
        _ => return Err("only PNG, JPEG, GIF and WebP pictures can be added".into()),
    };
    let failed = |e: std::io::Error| format!("cannot read the picture: {e}");
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(failed)?
        .take(MAX_IMAGE + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_IMAGE {
        return Err("the picture is larger than 20 MB".into());
    }
    Ok(format!(
        "data:image/{kind};base64,{}",
        STANDARD.encode(bytes)
    ))
}

fn chosen(path: FilePath) -> Result<PathBuf, String> {
    path.into_path().map_err(|e| e.to_string())
}

#[tauri::command]
fn vaults(access: State<'_, Access>) -> Vec<PathBuf> {
    access.vaults()
}

#[tauri::command]
fn remove_vault(
    access: State<'_, Access>,
    settings: State<'_, Settings>,
    folder: PathBuf,
) -> Result<(), String> {
    access.remove_vault(&folder);
    settings.set_folders(&access.vaults())
}

// The dialogs below block, so their commands are async: that keeps them off the
// window's thread.

/// Asks for a folder of plicos and remembers it.
#[tauri::command]
async fn add_vault(
    window: WebviewWindow,
    access: State<'_, Access>,
    settings: State<'_, Settings>,
) -> Result<Option<PathBuf>, String> {
    let Some(folder) = window
        .dialog()
        .file()
        .set_parent(&window)
        .blocking_pick_folder()
    else {
        return Ok(None);
    };
    let folder = chosen(folder)?;
    access.add_vault(folder.clone());
    settings.set_folders(&access.vaults())?;
    Ok(Some(folder))
}

/// Asks for files to put in a plico, or pictures to put in a note.
#[tauri::command]
async fn pick_files(
    window: WebviewWindow,
    access: State<'_, Access>,
    pictures: bool,
) -> Result<Vec<PathBuf>, String> {
    let mut dialog = window.dialog().file().set_parent(&window);
    if pictures {
        dialog = dialog.add_filter("Pictures", &PICTURES);
    }
    let picked = dialog.blocking_pick_files().unwrap_or_default();
    let paths = picked
        .into_iter()
        .map(chosen)
        .collect::<Result<Vec<_>, _>>()?;
    for path in &paths {
        access.allow_file(path);
    }
    Ok(paths)
}

/// Asks for one file to read: a plico or proof, or else root certificates.
#[tauri::command]
async fn pick_file(
    window: WebviewWindow,
    access: State<'_, Access>,
    proof: bool,
) -> Result<Option<PathBuf>, String> {
    let mut dialog = window.dialog().file().set_parent(&window);
    if proof {
        dialog = dialog
            .add_filter("Plico or proof", &["plico", "zip"])
            .add_filter("Any file", &["*"]);
    }
    let Some(path) = dialog.blocking_pick_file() else {
        return Ok(None);
    };
    let path = chosen(path)?;
    access.allow_file(&path);
    Ok(Some(path))
}

/// Asks where the files of a proof go.
#[tauri::command]
async fn pick_folder(
    window: WebviewWindow,
    access: State<'_, Access>,
) -> Result<Option<PathBuf>, String> {
    let Some(folder) = window
        .dialog()
        .file()
        .set_parent(&window)
        .blocking_pick_folder()
    else {
        return Ok(None);
    };
    let folder = chosen(folder)?;
    access.allow_folder(&folder);
    Ok(Some(folder))
}

/// Asks where to save the proof of `bundle`, suggesting a place beside it.
#[tauri::command]
async fn pick_proof_output(
    window: WebviewWindow,
    access: State<'_, Access>,
    bundle: PathBuf,
    name: String,
) -> Result<Option<PathBuf>, String> {
    let mut dialog = window
        .dialog()
        .file()
        .set_parent(&window)
        .add_filter("Zip", &["zip"]);
    if let Some(folder) = bundle.parent() {
        // The name shown in the window, which is not the file's if it is hidden.
        let stem = name.strip_suffix(".plico").unwrap_or(&name);
        dialog = dialog
            .set_directory(folder)
            .set_file_name(format!("{stem} - proof.zip"));
    }
    let Some(path) = dialog.blocking_save_file() else {
        return Ok(None);
    };
    let path = chosen(path)?;
    access.allow_output(&path);
    Ok(Some(path))
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Access::default())
        .manage(Passwords::default())
        .manage(Settings::default())
        .setup(|app| {
            let portable = settings::portable();
            let (base, directory) = match &portable {
                Some((base, data)) => (Some(base.clone()), data.clone()),
                None => (None, app.path().app_config_dir()?),
            };
            settings::open(&app.state(), &app.state(), &directory, base);
            // Made here, so that a portable window keeps its browser files with it.
            let config = app.config().app.windows[0].clone();
            let mut window = WebviewWindowBuilder::from_config(app.handle(), &config)?;
            if portable.is_some() {
                window = window.data_directory(directory.join("webview"));
            }
            window.build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            version,
            settings::settings,
            settings::set_preferences,
            authorities,
            list_folder,
            read_image,
            share_proof,
            check_proof,
            check_postmark,
            proof_file,
            save_proof_files,
            vaults,
            remove_vault,
            add_vault,
            pick_files,
            pick_file,
            pick_folder,
            pick_proof_output,
            stamp::stamp_plico,
            stamp::reveal_names,
            stamp::opens_any,
            files::new_folder,
            files::rename_entry,
            files::rename_hidden,
            files::hide_name,
            files::delete_plico,
            files::delete_folder,
            files::holds_plicos,
            files::show_in_folder,
            stamp::keep_password,
            stamp::forget_password,
            set_unsaved
        ])
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } if WRITING.load(Ordering::SeqCst) > 0 => {
                api.prevent_close();
            }
            WindowEvent::CloseRequested { api, .. } if UNSAVED.load(Ordering::SeqCst) > 0 => {
                api.prevent_close();
                let closing = window.clone();
                window
                    .dialog()
                    .message("Plicos that are not stamped yet will be lost.")
                    .title("Close Plico?")
                    .buttons(MessageDialogButtons::OkCancelCustom(
                        "Close".into(),
                        "Keep open".into(),
                    ))
                    .parent(window)
                    .show(move |close| {
                        if close {
                            let _ = closing.destroy();
                        }
                    });
            }
            // What is dropped on the window may be read, as if chosen.
            WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
                let access = window.state::<Access>();
                for path in paths {
                    access.allow_file(path);
                }
            }
            _ => {}
        })
        .run(tauri::generate_context!())
        .expect("cannot open the window");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_bundles_and_subfolders() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["a.plico", "b.PLICO", "c.txt"] {
            fs::write(directory.path().join(name), b"x").unwrap();
        }
        for name in ["d.plico", "Work", ".hidden"] {
            fs::create_dir(directory.path().join(name)).unwrap();
        }
        let listed = contents(directory.path()).unwrap();
        assert_eq!(listed.folders, ["d.plico", "Work"]);
        let mut names: Vec<_> = listed
            .bundles
            .into_iter()
            .map(|bundle| bundle.name)
            .collect();
        names.sort();
        assert_eq!(names, ["a.plico", "b.PLICO"]);
    }

    #[test]
    fn reads_pictures_and_nothing_else() {
        let directory = tempfile::tempdir().unwrap();
        let picture = directory.path().join("a.PNG");
        fs::write(&picture, b"abc").unwrap();
        assert_eq!(data_url(&picture).unwrap(), "data:image/png;base64,YWJj");

        let other = directory.path().join("a.txt");
        fs::write(&other, b"abc").unwrap();
        assert!(data_url(&other).is_err());
    }
}
