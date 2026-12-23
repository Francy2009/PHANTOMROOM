use super::*;

#[test]
fn hidden_files_and_whole_disks_are_never_offered() {
    let home = Some(Path::new("/home/ada"));
    for path in ["/home/ada/Documenti", "/home/ada/foto.png", "/srv/dati"] {
        assert!(may_be_sent(Path::new(path), home), "{path}");
    }
    for path in [
        "/",
        "/home",
        "/home/ada",
        "/home/ada/.ssh",
        "/home/ada/lavoro/.git",
        "/srv/.chiavi",
    ] {
        assert!(!may_be_sent(Path::new(path), home), "{path}");
    }
    assert!(may_be_sent(Path::new("/srv/dati"), None));
    assert!(!may_be_sent(Path::new("/"), None));
    // Unusual, but it must not hide everything.
    let hidden_home = Some(Path::new("/var/.home/ada"));
    assert!(may_be_sent(Path::new("/var/.home/ada/foto"), hidden_home));
}

#[test]
fn the_personal_folder_is_offered_entry_by_entry() {
    let home = std::env::temp_dir().join(format!("phantom-home-{}", std::process::id()));
    for folder in ["Documenti", ".ssh", "snap"] {
        std::fs::create_dir_all(home.join(folder)).expect("folder");
    }
    let link = |to: &str, name: &str| {
        std::os::unix::fs::symlink(home.join(to), home.join(name)).expect("link");
    };
    link("Documenti", "collegamento");
    link(".ssh", "chiavi");
    link("", "tutto");
    link("manca", "rotto");

    let real = std::fs::canonicalize(&home).expect("home");
    let mut found = personal_files(Some(home.clone()), Some(home.join("Documenti")));
    let nothing = personal_files(None, Some(PathBuf::from("/")));
    std::fs::remove_dir_all(&home).expect("clean up");
    found.dedup();
    assert_eq!(found, [real.join("Documenti")]);
    assert!(nothing.is_empty());
}
