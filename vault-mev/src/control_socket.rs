//! Keep the Linux control endpoint visible through the same mount as the discovery file.
use {
    ipc_channel::ipc::IpcOneShotServer,
    serde::{de::DeserializeOwned, Serialize},
    std::{io, path::Path},
};

pub(super) fn bind<T: Serialize + DeserializeOwned>(
    control_path: &Path,
) -> io::Result<(IpcOneShotServer<T>, String)> {
    #[cfg(target_os = "linux")]
    {
        // Publish an absolute name even for a relative control path. Do not resolve
        // symlinks: a host-only mount target may have a different container path.
        let path = std::path::absolute(control_path)?;
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "expected a control file path")
        })?;
        IpcOneShotServer::new_in(parent)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Other transports (for example Mach ports) do not use Linux socket paths.
        let _ = control_path;
        IpcOneShotServer::new()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use {
        super::*,
        ipc_channel::ipc::IpcSender,
        std::{
            fs,
            os::unix::fs::{FileTypeExt, PermissionsExt},
        },
    };

    #[test]
    fn control_socket_follows_discovery_file_across_reconnects() {
        let control = Path::new("control");
        let parent = std::env::current_dir().unwrap();
        let (first, name) = bind::<u64>(control).unwrap();
        let socket = Path::new(&name);
        let dir = socket.parent().unwrap();
        assert_eq!(dir.parent(), Some(parent.as_path()));
        assert_eq!(
            fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(fs::metadata(socket).unwrap().file_type().is_socket());
        let sender = IpcSender::<u64>::connect(name.clone()).unwrap();
        sender.send(42).unwrap();
        let (receiver, value) = first.accept().unwrap();
        assert_eq!(value, 42);
        assert!(!dir.exists());
        sender.send(43).unwrap();
        assert_eq!(receiver.recv().unwrap(), 43);
        let (second, next) = bind::<u64>(&parent.join(control)).unwrap();
        assert_ne!(name, next);
        assert_eq!(
            Path::new(&next).parent().unwrap().parent(),
            Some(parent.as_path())
        );
        drop(second);
        assert!(!Path::new(&next).exists());
    }

    #[test]
    fn invalid_control_directory_does_not_fall_back_to_system_temp() {
        assert!(bind::<u64>(Path::new("Cargo.toml/control")).is_err());
    }
}
