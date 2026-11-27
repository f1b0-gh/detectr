use super::{BuildError, MANIFEST, TOTAL_LIMIT, invalid, io};
use std::{collections::BTreeMap, fs, io::Read, path::Path};
pub(crate) fn relative(path: &str) -> Result<(), BuildError> {
    if path.is_empty()
        || path.len() > 256
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(invalid(
            MANIFEST,
            "file paths must be relative, without empty, '.' or '..' components",
        ));
    }
    Ok(())
}

// Keeps exact source bytes for repeat references; no second filesystem read.
pub(super) struct Sources<F> {
    pub(super) read: F,
    pub(super) files: BTreeMap<String, Vec<u8>>,
    pub(super) total: usize,
}
impl<F: FnMut(&str, usize) -> Result<Vec<u8>, BuildError>> Sources<F> {
    pub(super) fn get(&mut self, path: &str, limit: usize) -> Result<&[u8], BuildError> {
        relative(path)?;
        if !self.files.contains_key(path) {
            if self.files.len() >= 64 {
                return Err(invalid(MANIFEST, "more than 64 source files"));
            }
            let allowance = limit.min(TOTAL_LIMIT.saturating_sub(self.total));
            let bytes = (self.read)(path, allowance)?;
            if bytes.len() > limit || bytes.len() > TOTAL_LIMIT.saturating_sub(self.total) {
                return Err(invalid(path, "source byte limit exceeded"));
            }
            self.total += bytes.len();
            self.files.insert(path.into(), bytes);
        }
        self.files
            .get(path)
            .filter(|bytes| bytes.len() <= limit)
            .map(Vec::as_slice)
            .ok_or_else(|| invalid(path, "source byte limit exceeded"))
    }
}

pub(crate) fn read_source(
    root: &Path,
    relative_path: &str,
    limit: usize,
) -> Result<Vec<u8>, BuildError> {
    relative(relative_path)?;
    let mut path = root.to_path_buf();
    for component in relative_path.split('/') {
        path.push(component);
        let metadata = fs::symlink_metadata(&path).map_err(|e| io(&path, e))?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(relative_path, "symlinks are not allowed"));
        }
    }
    let metadata = fs::metadata(&path).map_err(|e| io(&path, e))?;
    if !metadata.is_file() {
        return Err(invalid(relative_path, "expected a regular file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .map_err(|e| io(&path, e))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io(&path, e))?;
    Ok(bytes)
}
