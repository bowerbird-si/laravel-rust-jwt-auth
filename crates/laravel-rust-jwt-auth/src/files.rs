use std::{
    fs::OpenOptions,
    io::{self, Read},
    path::Path,
};

pub(crate) fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(file)
}

pub(crate) fn read_regular(path: impl AsRef<Path>) -> io::Result<String> {
    let mut value = String::new();
    open_regular(path.as_ref())?.read_to_string(&mut value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regular_files_only() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(read_regular(dir.path()).is_err());
        let file = dir.path().join("input");
        std::fs::write(&file, "value")?;
        assert_eq!(read_regular(file)?, "value");
        Ok(())
    }
}
