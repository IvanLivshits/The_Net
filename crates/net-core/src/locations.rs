use std::{ffi::OsString, path::PathBuf};

const KEY_FILE: &str = "NET_KEY_FILE";
const ROOT_DIR: &str = "NET_ROOT_DIR";
const DIR: &str = ".thenet";

/// Where The Net keeps the files of this machine when nobody names another place.
///
/// Every program of The Net starts from these paths, so they all work on one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locations {
    /// The file with the secret key of this node.
    pub key_file: PathBuf,
    /// The directory with the root keys of the person.
    pub root_dir: PathBuf,
}

impl Locations {
    /// Reads the paths from the environment.
    ///
    /// `NET_KEY_FILE` names the key file and `NET_ROOT_DIR` names the root directory. A
    /// path without its variable is `.thenet/node.key` or `.thenet/root` in the home
    /// directory. The home directory is `HOME`, then `USERPROFILE`, then the current
    /// directory.
    pub fn from_env() -> Self {
        Self::from(
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os(KEY_FILE),
            std::env::var_os(ROOT_DIR),
        )
    }

    fn from(
        home: Option<OsString>,
        profile: Option<OsString>,
        key_file: Option<OsString>,
        root_dir: Option<OsString>,
    ) -> Self {
        let dir = home
            .or(profile)
            .map(PathBuf::from)
            .unwrap_or_else(|| ".".into())
            .join(DIR);
        Self {
            key_file: key_file
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.join("node.key")),
            root_dir: root_dir
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.join("root")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{KEY_FILE, Locations, ROOT_DIR};

    #[test]
    fn the_default_paths_are_inside_the_thenet_directory_of_home() {
        let locations = Locations::from(Some("/home/u".into()), None, None, None);

        assert_eq!(locations.key_file, Path::new("/home/u/.thenet/node.key"));
        assert_eq!(locations.root_dir, Path::new("/home/u/.thenet/root"));
    }

    #[test]
    fn the_home_directory_is_home_then_the_user_profile_then_the_current_directory() {
        let (unix, windows) = (Some("/home/u".into()), Some("C:/Users/u".into()));

        assert_eq!(
            Locations::from(unix, windows.clone(), None, None).root_dir,
            Path::new("/home/u/.thenet/root")
        );
        assert_eq!(
            Locations::from(None, windows, None, None).root_dir,
            Path::new("C:/Users/u/.thenet/root")
        );
        assert_eq!(
            Locations::from(None, None, None, None).root_dir,
            Path::new("./.thenet/root")
        );
    }

    #[test]
    fn a_variable_moves_only_its_own_path() {
        let home = || Some("/home/u".into());

        let moved_key = Locations::from(home(), None, Some("/keys/a.key".into()), None);
        let moved_root = Locations::from(home(), None, None, Some("/roots/a".into()));

        assert_eq!(moved_key.key_file, Path::new("/keys/a.key"));
        assert_eq!(moved_key.root_dir, Path::new("/home/u/.thenet/root"));
        assert_eq!(moved_root.key_file, Path::new("/home/u/.thenet/node.key"));
        assert_eq!(moved_root.root_dir, Path::new("/roots/a"));
    }

    #[test]
    fn the_environment_gives_the_paths() {
        let expected = Locations::from(
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os(KEY_FILE),
            std::env::var_os(ROOT_DIR),
        );

        assert_eq!(Locations::from_env(), expected);
    }
}
