//! Owned scratch directories shared by host integration tests.
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
#[derive(Debug)]
pub struct OwnedDir(pub PathBuf);
impl OwnedDir {
    pub fn new() -> io::Result<Self> {
        let parent = std::env::var_os("DETECTR_TEST_ROOT")
            .or_else(|| std::env::var_os("DETECTR_PUBLICATION_TEST_DIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp/detectr"));
        if !parent.is_absolute()
            || !parent.starts_with("/tmp/detectr")
            || parent
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(io::Error::other("test root must be under /tmp/detectr"));
        }
        for p in parent.ancestors() {
            match fs::symlink_metadata(p) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(io::Error::other("symlink test root"));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
                _ => {}
            }
        }
        fs::create_dir_all(&parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata(&parent)?.uid() != fs::metadata("/proc/self")?.uid() {
                return Err(io::Error::other("test root is not owned"));
            }
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..64 {
            let path = parent.join(format!(
                "fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("cannot allocate owned test directory"))
    }
}
impl std::ops::Deref for OwnedDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl Drop for OwnedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
