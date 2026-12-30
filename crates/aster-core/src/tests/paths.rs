use super::*;

#[test]
fn xdg_roots_and_system_layout() {
    for value in [None, Some(OsStr::new("")), Some(OsStr::new("relative"))] {
        assert_eq!(
            resolve_root(value, Some(OsStr::new("/home/test")), ".config").unwrap(),
            Path::new("/home/test/.config")
        );
    }
    assert_eq!(
        resolve_root(Some(OsStr::new("/data")), None, ".local/share").unwrap(),
        Path::new("/data")
    );
    let paths = Paths::new(true);
    assert_eq!(
        paths.peers_directory().unwrap(),
        Path::new("/etc/aster/peers.d")
    );
    assert_eq!(
        paths.config_file().unwrap(),
        Path::new("/etc/aster/agent.json")
    );
    assert_eq!(
        paths.identity_file().unwrap(),
        Path::new("/var/lib/aster/keys/identity.key")
    );
    assert_eq!(
        paths.token_file().unwrap(),
        Path::new("/var/lib/aster/keys/api-token")
    );
    assert_eq!(
        paths.node_directory().unwrap(),
        Path::new("/var/lib/aster/node")
    );
    assert_eq!(
        paths.client_directory().unwrap(),
        Path::new("/var/lib/aster/asterctl")
    );
    assert_eq!(
        paths.mission_directory("mission space").unwrap(),
        Path::new("/var/lib/aster/missions/mission space")
    );
}
