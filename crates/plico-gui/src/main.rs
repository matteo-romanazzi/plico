//! Desktop window for `plico-core`. The screens are in `ui/`; this side does
//! what a web page cannot.
//!
//! Mostly a preview of the layout: only proofs work on real files, sharing one
//! and checking one.

// A released build opens no console window on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::UNIX_EPOCH;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use plico_core::Trust;
use serde::Serialize;
use zeroize::Zeroizing;

/// Largest picture that goes into a note.
const MAX_IMAGE: u64 = 20 << 20;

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

/// What is directly inside `folder`.
#[tauri::command]
fn list_folder(folder: &Path) -> Result<Folder, String> {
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
    bundle: PathBuf,
    password: String,
    roots: Option<PathBuf>,
    output: PathBuf,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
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
async fn check_proof(proof: PathBuf, roots: Option<PathBuf>) -> Result<Proof, String> {
    background(move || {
        let trust = trust_of(roots.as_deref())?;
        plico_core::verify_proof(reader(&proof)?, &trust)
            .map(proof_of)
            .map_err(|e| e.to_string())
    })
    .await
}

/// The bytes of one file of a proof, for showing it. Nothing goes to disk.
#[tauri::command]
async fn proof_file(
    proof: PathBuf,
    roots: Option<PathBuf>,
    index: usize,
) -> Result<tauri::ipc::Response, String> {
    background(move || {
        let trust = trust_of(roots.as_deref())?;
        plico_core::read_proof_file(reader(&proof)?, &trust, index, MAX_PREVIEW)
            .map(tauri::ipc::Response::new)
            .map_err(|e| e.to_string())
    })
    .await
}

/// Returns how many files were written.
#[tauri::command]
async fn save_proof_files(
    proof: PathBuf,
    roots: Option<PathBuf>,
    folder: PathBuf,
) -> Result<usize, String> {
    WRITING.fetch_add(1, Ordering::SeqCst);
    let result = background(move || {
        let trust = trust_of(roots.as_deref())?;
        plico_core::extract_proof(reader(&proof)?, &trust, &folder)
            .map(|(_, written)| written.len())
            .map_err(|e| e.to_string())
    })
    .await;
    WRITING.fetch_sub(1, Ordering::SeqCst);
    result
}

/// The picture at `path` as a `data:` URL, which the editor can hold.
#[tauri::command]
fn read_image(path: &Path) -> Result<String, String> {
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

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            authorities,
            list_folder,
            read_image,
            share_proof,
            check_proof,
            proof_file,
            save_proof_files
        ])
        .on_window_event(|_, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && WRITING.load(Ordering::SeqCst) > 0
            {
                api.prevent_close();
            }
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
        let listed = list_folder(directory.path()).unwrap();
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
        assert_eq!(read_image(&picture).unwrap(), "data:image/png;base64,YWJj");

        let other = directory.path().join("a.txt");
        fs::write(&other, b"abc").unwrap();
        assert!(read_image(&other).is_err());
    }
}
