//! `setup` and `uninstall`: the key, and on macOS the split tunnel list, with
//! the check that nobody else can put a different program at the path in it,
//! and the hardened install that makes sure of it. Also `check_path`, which
//! makes sure that the test tunnels go around Mullvad.

use crate::error::Command;
use crate::relays::Relays;
use crate::{key, mullvad, Res};
use std::path::Path;

/// The exit code of `setup --no-new-key` when setup would add a device to the
/// Mullvad account (see `KeyStep::AskFirst`). The menu bar app then asks the
/// user, and after a yes runs plain `setup`. Any other error exits with 1. The
/// app has it as `askFirst`: widget/build.sh checks that the two are the same.
const ASK_FIRST: i32 = 3;

/// What `setup` does with the key, before anything else.
#[derive(Debug, PartialEq)]
enum KeyStep {
    /// Make a new key, and so a new device on the account (see `key::create`).
    Create,
    /// Keep the key, and adopt or delete a key in ".new" (see `key::recover`).
    Recover,
    /// `--no-new-key` and setup would make a key: no call to the Mullvad API
    /// and no change, only the exit code `ASK_FIRST`.
    AskFirst,
}

/// The `KeyStep` of `setup`. `has_key`: `key::load` gives a key. A new key is
/// made with `--new-key` or with no key that loads; `--no-new-key` turns that
/// into `AskFirst`.
fn key_step(new_key: bool, no_new_key: bool, has_key: bool) -> KeyStep {
    match (new_key || !has_key, no_new_key) {
        (true, true) => KeyStep::AskFirst,
        (true, false) => KeyStep::Create,
        (false, _) => KeyStep::Recover,
    }
}

/// The key and the split tunnel list: see docs/setup.md.
/// With a key and no --new-key, no new key, but a key of an earlier `setup
/// --new-key` whose reply was lost is adopted or deleted (see `key::recover`).
/// If that fails, the old key still works: setup goes on, and tries again the
/// next time. With `no_new_key` and no key, it stops first: see `KeyStep::AskFirst`.
pub fn setup(relays: &Relays, new_key: bool, no_new_key: bool) -> Res<()> {
    let exe = exe()?;
    let key = match key_step(new_key, no_new_key, key::load().is_ok()) {
        KeyStep::AskFirst => {
            println!(
                "No key: setup would add a device to your Mullvad account, so it made no change. Run setup to add it."
            );
            std::process::exit(ASK_FIRST);
        }
        KeyStep::Create => Some(key::create(relays, &exe, Command::setup(new_key))?),
        KeyStep::Recover => key::recover(relays, &exe).unwrap_or_else(|e| {
            eprintln!("The key of an earlier setup --new-key stays in key.json.new ({e}): the next setup tries again.");
            None
        }),
    };
    if let Some(key) = key {
        println!(
            "New device \"{}\" on your Mullvad account, tunnel address {}.",
            key.name, key.address
        );
        println!("A new key needs about 2 minutes to reach all relays. Before that, some relays give no handshake.");
    }
    if cfg!(target_os = "macos") {
        if !mullvad::is_excluded(&exe)? {
            mullvad::exclude(&exe)?;
            println!("Added {exe} to the Mullvad split tunnel list.");
        }
        let excluded = mullvad::excluded_paths()?;
        remove_stale(&excluded)?;
        if user_writable(Path::new(&exe)) {
            println!("{}", writable_warning(&exe));
        } else {
            remove_replaceable(&excluded, &exe)?;
        }
    }
    println!("Setup is complete.");
    Ok(())
}

/// The file name of this program. A path in the split tunnel list with this
/// name and no file is left from a copy that was deleted or moved.
const PROGRAM: &str = "mullvad-relay-picker";

/// True if the path is a copy of this program, by its file name.
fn is_copy(path: &str) -> bool {
    Path::new(path).file_name().is_some_and(|n| n == PROGRAM)
}

/// The paths in `excluded` of copies of this program that are `gone`.
fn stale(excluded: &[String], gone: impl Fn(&str) -> bool) -> Vec<String> {
    excluded.iter().filter(|p| is_copy(p) && gone(p)).cloned().collect()
}

/// True only if the path surely does not exist. A path that this user may not
/// look at (an error) can be a copy that still runs: it is not gone.
fn surely_gone(path: &str) -> bool {
    matches!(Path::new(path).try_exists(), Ok(false))
}

/// macOS: remove the stale paths of this program (see `stale`) from the split tunnel list.
fn remove_stale(excluded: &[String]) -> Res<()> {
    for path in stale(excluded, surely_gone) {
        mullvad::include(&path)?;
        println!("Removed {path} from the Mullvad split tunnel list: that copy no longer exists.");
    }
    Ok(())
}

/// True if this user can replace the program at `exe`: write to the file, or
/// to any folder on its path up to `/`, or own one of them (the owner can give
/// itself the right to write). With a folder that the user can write to, they
/// can rename the folder below it and make the same path again. Only asks the
/// system (access(2), stat(2)): nothing opens the program to write, as macOS
/// kills a program that starts while a file handle can write to it. A sticky
/// folder that the user can write to (such as /private/tmp) counts too,
/// although only the owner of a folder in it can rename that folder: a false
/// alarm there is better than a missed one.
fn user_writable(exe: &Path) -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    let me = unsafe { libc::geteuid() };
    exe.ancestors().any(|path| replaceable(path, me))
}

/// True if the user `uid` (this user) may write to the path, or owns it. The
/// owner of a path that it cannot look at (an error) counts as another user.
fn replaceable(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    can_write(path) || std::fs::metadata(path).is_ok_and(|m| m.uid() == uid)
}

/// access(2) with W_OK: true if this user may write to the path. A path that
/// cannot go to the system (a zero byte in it) counts as writable.
fn can_write(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(text) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: `text` is a C string that lives until the call returns.
    unsafe { libc::access(text.as_ptr(), libc::W_OK) == 0 }
}

/// The folder of the hardened install. Root owns it and every folder above it,
/// and an admin user can't write to any of them, so only `sudo` can change the
/// program in it. The program still runs as the user: only the copy needs root.
/// The menu bar app runs the copy here when there is one (`hardenedFolder` in
/// widget/MullvadRelayPicker.swift): widget/build.sh checks that the two are the same.
const HARDENED_DIR: &str = "/Library/Application Support/MullvadRelayPicker";

/// True if `exe` is the copy of the hardened install.
fn is_hardened(exe: &str) -> bool {
    Path::new(exe).parent() == Some(Path::new(HARDENED_DIR))
}

/// A path for the shell, in single quotes.
fn quoted(path: &str) -> String {
    format!("'{}'", path.replace('\'', r"'\''"))
}

/// The commands of the hardened install of the program at `exe`: see docs/setup.md.
fn hardened_install(exe: &str) -> String {
    let dir = quoted(HARDENED_DIR);
    format!(
        "sudo install -d -o root -g wheel -m 755 {dir} && sudo install -o root -g wheel -m 755 {} {dir}/",
        quoted(exe)
    )
}

/// The warning of `setup` for a program that this user can replace. Any
/// program at that path goes around the VPN.
fn writable_warning(exe: &str) -> String {
    let then = if exe.contains(".app/Contents/MacOS/") {
        "then quit MullvadRelayPicker and open it again: it runs that copy".to_owned()
    } else {
        format!("then run setup with {}", quoted(&format!("{HARDENED_DIR}/{PROGRAM}")))
    };
    format!(
        "Warning: you can write to {exe} or a folder above it, so any program of yours can put a \
         different program there, and that program goes around the VPN too. To put a copy where only \
         root can change it (it still runs as you), run: {}\n{then}. See \"The hardened install\" in docs/setup.md.",
        hardened_install(exe)
    )
}

/// The copies of this program in `excluded`, other than `exe`, that are not
/// `gone` and that this user can replace (`writable`).
fn replaceable_copies(
    excluded: &[String],
    exe: &str,
    gone: impl Fn(&str) -> bool,
    writable: impl Fn(&str) -> bool,
) -> Vec<String> {
    staying(excluded, exe, gone)
        .into_iter()
        .filter(|p| writable(p))
        .collect()
}

/// macOS, for `setup` with a copy that this user can't replace, such as the
/// hardened install: take the copies of this program that the user can replace
/// (the one in the app, say) off the split tunnel list, or any program of the
/// user's could still take their place there.
fn remove_replaceable(excluded: &[String], exe: &str) -> Res<()> {
    for path in replaceable_copies(excluded, exe, surely_gone, |p| user_writable(Path::new(p))) {
        mullvad::include(&path)?;
        println!(
            "Removed {path} from the Mullvad split tunnel list: you can replace that copy, and only root can change {exe}."
        );
    }
    Ok(())
}

/// Undo `setup`: the split tunnel list (macOS), then the device (with
/// `remove_device`). The program leaves the list first, so that the calls to
/// the Mullvad API go through the VPN with no tunnel of its own (see
/// `key::remove_device`): they work with a key that is no longer on the
/// account, or with only a key in ".new". If the device removal fails, run
/// uninstall again. `from_app`: the menu bar app runs this, so the advice is
/// for the app, and there is no last line "Uninstall is complete.": the app
/// gives its own.
pub fn uninstall(relays: &Relays, remove_device: bool, from_app: bool) -> Res<()> {
    let exe = exe()?;
    let others = if cfg!(target_os = "macos") {
        leave_split_tunnel_list(&exe)?
    } else {
        Vec::new()
    };
    // Before the device: its removal can fail.
    print_staying(&others, remove_device, from_app);
    if remove_device {
        println!("{}", key::remove_device(relays, &exe, Command::uninstall(from_app))?);
    } else if let Ok(key) = key::load() {
        let name = if key.name.is_empty() {
            String::new()
        } else {
            format!(" \"{}\"", key.name)
        };
        let how = if from_app {
            "remove it in the Mullvad app"
        } else {
            "remove it in the Mullvad app, or with uninstall --remove-device"
        };
        println!(
            "The device{name} of mullvad-relay-picker, which all its copies on this computer \
             share, stays on your Mullvad account: {how}."
        );
    }
    // Root owns the copy of the hardened install: only sudo can delete it.
    let sudo_rm = format!("sudo rm -r {}", quoted(HARDENED_DIR));
    if from_app {
        if is_hardened(&exe) {
            println!("Root owns the test program in {HARDENED_DIR}, so delete it in Terminal with: {sudo_rm}");
        }
        return Ok(());
    }
    if is_hardened(&exe) {
        println!(
            "Uninstall is complete. Root owns the program, so delete it with: {sudo_rm}\nA later setup would add it back to the split tunnel list."
        );
    } else if cfg!(target_os = "macos") {
        println!("Uninstall is complete. Delete the program now: a later setup adds it back to the split tunnel list.");
    } else {
        println!("Uninstall is complete. Delete the program now.");
    }
    Ok(())
}

/// For `uninstall`: name the other copies of this program that stay in the
/// split tunnel list (`others`, see `staying`). With `remove_device` their key
/// goes too; without it they keep the same key. `from_app`: see `uninstall`.
fn print_staying(others: &[String], remove_device: bool, from_app: bool) {
    if others.is_empty() {
        return;
    }
    let key = if remove_device {
        ""
    } else {
        ", and they use the same key"
    };
    let how = if from_app {
        "Remove them in the split tunneling settings of the Mullvad app."
    } else {
        "Run uninstall with each of them."
    };
    println!(
        "These copies stay in the Mullvad split tunnel list, so they still go around the \
         VPN{key}: {}. {how}",
        others.join(", ")
    );
}

/// macOS, for `uninstall`: remove `exe` and the stale copies from the split
/// tunnel list. Returns the other copies, which stay in it (see `staying`).
fn leave_split_tunnel_list(exe: &str) -> Res<Vec<String>> {
    let excluded = mullvad::excluded_paths()?;
    if excluded.iter().any(|p| p == exe) {
        mullvad::include(exe)?;
        println!("Removed {exe} from the Mullvad split tunnel list.");
    } else {
        println!("{exe} was not in the Mullvad split tunnel list.");
    }
    remove_stale(&excluded)?;
    Ok(staying(&excluded, exe, surely_gone))
}

/// The paths in `excluded` of the other copies of this program (not `exe`)
/// that are not `gone`: `uninstall` leaves them in the list.
fn staying(excluded: &[String], exe: &str, gone: impl Fn(&str) -> bool) -> Vec<String> {
    excluded
        .iter()
        .filter(|p| is_copy(p) && *p != exe && !gone(p))
        .cloned()
        .collect()
}

fn exe() -> Res<String> {
    Ok(std::env::current_exe()?.canonicalize()?.to_string_lossy().into_owned())
}

/// With Mullvad connected, the test tunnels must go around it. If not, each
/// test tunnel is inside the tunnel of the current relay and the result is wrong.
pub fn check_path() -> Res<()> {
    let Some(hostname) = mullvad::connected_relay()? else {
        return Ok(());
    };
    if cfg!(target_os = "linux") {
        mullvad::exclude_process(std::process::id())?;
    } else if !mullvad::is_excluded(&exe()?)? {
        return Err(
            "Mullvad is connected and this program is not in its split tunnel list; run: mullvad-relay-picker setup"
                .into(),
        );
    }
    if mullvad::exits_through_mullvad(&hostname)? {
        return Err("this program is in the Mullvad split tunnel list, but its packets go through the tunnel".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_with_no_new_key_asks_first_where_setup_would_make_a_key() {
        // Plain setup: a key only if none loads.
        assert_eq!(key_step(false, false, false), KeyStep::Create);
        assert_eq!(key_step(false, false, true), KeyStep::Recover);
        assert_eq!(key_step(true, false, true), KeyStep::Create);
        // The app: no key that loads gives the exit code, a key the normal setup.
        assert_eq!(key_step(false, true, false), KeyStep::AskFirst);
        assert_eq!(key_step(false, true, true), KeyStep::Recover);
        assert_ne!(ASK_FIRST, 1, "1 is any other error");
    }

    #[test]
    fn stale_paths_are_copies_of_this_program_that_are_gone() {
        let excluded = [
            "/Applications/MullvadRelayPicker.app/Contents/MacOS/mullvad-relay-picker".to_owned(),
            "/old/target/release/mullvad-relay-picker".to_owned(),
            "/old/other-program".to_owned(),
        ];
        let gone = |p: &str| !p.starts_with("/Applications/");
        assert_eq!(stale(&excluded, gone), ["/old/target/release/mullvad-relay-picker"]);
        // Uninstall: the other copies that are there stay, and no other program is named.
        let (app, old) = (&excluded[0], &excluded[1]);
        assert_eq!(staying(&excluded, old, gone), [app.as_str()]);
        assert!(staying(&excluded, app, gone).is_empty(), "the old copy is gone");
        assert_eq!(staying(&excluded, app, |_| false), [old.as_str()]);
        // Only a path that surely does not exist is gone.
        assert!(surely_gone("/no/such/folder/mullvad-relay-picker"));
        assert!(!surely_gone("/bin/sh"));
    }

    #[test]
    fn a_program_that_this_user_can_replace_is_writable() {
        let dir = std::env::temp_dir().join(format!("mullvad-relay-picker-writable-{}", std::process::id()));
        let folder = dir.join("bin");
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join(PROGRAM);
        std::fs::write(&program, "x").unwrap();
        assert!(user_writable(&program));
        // The file and its folder are read-only, but the folder above is not:
        // the user can rename the folder and make the path again.
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        mode(&program, 0o555).unwrap();
        mode(&folder, 0o555).unwrap();
        assert!(user_writable(&program));
        // With no right to write, the owner can still give it to itself.
        // SAFETY: geteuid has no arguments and cannot fail.
        let me = unsafe { libc::geteuid() };
        if me != 0 {
            for path in [&program, &folder] {
                assert!(!can_write(path) && replaceable(path, me), "{}", path.display());
            }
            assert!(!replaceable(Path::new("/"), me), "root owns /");
        }
        mode(&folder, 0o755).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // A system program in folders that root owns (not as root).
        // SAFETY: getuid has no arguments and cannot fail.
        if unsafe { libc::getuid() } != 0 {
            assert!(!user_writable(Path::new("/bin/sh")));
        }
    }

    #[test]
    fn the_warning_gives_the_hardened_install() {
        let app = "/Applications/My Apps/MullvadRelayPicker.app/Contents/MacOS/mullvad-relay-picker";
        let warning = writable_warning(app);
        assert!(
            warning.contains(&format!(
                "sudo install -o root -g wheel -m 755 '{app}' '/Library/Application Support/MullvadRelayPicker'/"
            )),
            "{warning}"
        );
        assert!(warning.contains("open it again"), "{warning}");
        let program = writable_warning("/Users/me/.cargo/bin/mullvad-relay-picker");
        assert!(
            program.contains("run setup with '/Library/Application Support/MullvadRelayPicker/mullvad-relay-picker'"),
            "{program}"
        );
        assert_eq!(quoted("/a b/it's"), r"'/a b/it'\''s'");
        assert!(is_hardened(
            "/Library/Application Support/MullvadRelayPicker/mullvad-relay-picker"
        ));
        assert!(!is_hardened(app));
    }

    #[test]
    fn setup_with_the_hardened_copy_removes_the_copies_that_the_user_can_replace() {
        let hardened = "/Library/Application Support/MullvadRelayPicker/mullvad-relay-picker";
        let excluded = [
            "/Applications/MullvadRelayPicker.app/Contents/MacOS/mullvad-relay-picker".to_owned(),
            hardened.to_owned(),
            "/usr/local/libexec/mullvad-relay-picker/mullvad-relay-picker".to_owned(),
            "/old/target/release/mullvad-relay-picker".to_owned(),
            "/Users/me/bin/other-program".to_owned(),
        ];
        let gone = |p: &str| p.starts_with("/old/");
        let writable = |p: &str| p.starts_with("/Applications/") || p.starts_with("/old/") || p.starts_with("/Users/");
        // Not itself, not one that is gone (remove_stale does that), not another
        // program, and not another copy that only root can change.
        assert_eq!(
            replaceable_copies(&excluded, hardened, gone, writable),
            [excluded[0].as_str()]
        );
        // A real system path: root owns all of /Library/Application Support.
        // SAFETY: getuid has no arguments and cannot fail.
        if unsafe { libc::getuid() } != 0 {
            assert!(!user_writable(Path::new(HARDENED_DIR)));
        }
    }
}
