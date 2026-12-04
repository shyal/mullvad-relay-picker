//! The command that runs, for the advice in an error, and the errors that
//! have a type of their own. Any other error is a boxed one (`Res`).

use std::fmt;

/// The command that the user ran, for the advice in an error. install.rs makes it
/// from the arguments (see `setup` and `uninstall` there), so nothing below it
/// looks at the command line.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Command {
    /// Plain `setup`: with a key it makes no key (see `key::recover`), with no
    /// key it makes one (see `key::create`).
    Setup,
    /// `setup --new-key`: see `key::create`.
    NewKey,
    /// `uninstall --remove-device`: see `key::remove_device`.
    Uninstall,
    /// `uninstall --remove-device --from-app`: the menu bar app runs it, so the
    /// advice names its menu item, not a command (see `run_again`).
    UninstallApp,
    Scan,
    Test,
}

impl Command {
    /// `setup`, or `setup --new-key` with `new_key`.
    pub fn setup(new_key: bool) -> Command {
        if new_key {
            Command::NewKey
        } else {
            Command::Setup
        }
    }

    /// `uninstall --remove-device`, from the menu bar app with `from_app`.
    pub fn uninstall(from_app: bool) -> Command {
        if from_app {
            Command::UninstallApp
        } else {
            Command::Uninstall
        }
    }

    /// How the advice names the command.
    pub fn name(self) -> &'static str {
        match self {
            Command::Setup => "setup",
            Command::NewKey => "setup --new-key",
            Command::Uninstall => "uninstall --remove-device",
            Command::UninstallApp => "\"Uninstall…\" in the menu",
            Command::Scan => "scan",
            Command::Test => "test",
        }
    }

    /// The advice to run the command again, to follow a colon or "then". From
    /// the app, the user chooses its menu item again.
    pub fn run_again(self) -> String {
        match self {
            Command::UninstallApp => format!("choose {} again, with the check box for the device", self.name()),
            _ => format!("run {} again", self.name()),
        }
    }

    pub fn is_uninstall(self) -> bool {
        matches!(self, Command::Uninstall | Command::UninstallApp)
    }
}

/// The errors with a type of their own: the ones a caller tells apart from
/// the rest, or that can be (each variant says which), and the ones with
/// the advice for the command in them. Each one is a single line: the menu bar
/// app shows only the last line of the output.
#[derive(Debug)]
pub enum Error {
    /// The Mullvad API answered with a status that is not 2xx. `message` names
    /// the call. Any other error of a call has no reply: then the call can have
    /// happened. `key::failed_add` acts on it, through `not_done`.
    Refused { status: u16, message: String },
    /// The relay gave no WireGuard handshake in time (`tunnel::Tunnel::open`).
    /// No caller tells it apart yet: a relay with no handshake and one that
    /// fails in any other way count the same today.
    NoHandshake,
    /// Mullvad is in a state that is neither connected nor off, for a command
    /// that needs one of the two. `state` and `locked_down` are those of
    /// `mullvad::State::Unsettled`. It has the advice in it, so
    /// `key::may_stay` adds none.
    Unsettled {
        state: String,
        locked_down: bool,
        command: Command,
    },
    /// No key file that can be read: setup has not run (`key::load`). No caller
    /// tells it apart yet: setup and uninstall treat any key that does not load
    /// as no key.
    NoKey,
    /// An error, and after it the advice for the command that was run (see
    /// `key::tunnel_advice`). Nothing more is added to it (see `key::may_stay`).
    Advised { error: String, advice: String },
    /// Any other error.
    Other(Box<dyn std::error::Error>),
}

impl Error {
    /// The error is a refusal of the request (4xx): Mullvad did not do the
    /// call. After a 5xx, or with no reply, it can have done it.
    pub fn not_done(&self) -> bool {
        matches!(self, Error::Refused { status, .. } if (400..500).contains(status))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Refused { message, .. } => f.write_str(message),
            Error::NoHandshake => f.write_str("no handshake"),
            Error::Unsettled {
                state,
                locked_down,
                command,
            } => {
                let wait = if *locked_down {
                    "connect it"
                } else {
                    "wait until it is connected (or disconnected)"
                };
                write!(f, "Mullvad is {state}: {wait}, then {}", command.run_again())
            }
            Error::NoKey => f.write_str("no key; run: mullvad-relay-picker setup"),
            Error::Advised { error, advice } => write!(f, "{error}. {advice}"),
            Error::Other(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for Error {}

impl From<Box<dyn std::error::Error>> for Error {
    fn from(error: Box<dyn std::error::Error>) -> Self {
        Error::Other(error)
    }
}

impl From<String> for Error {
    fn from(error: String) -> Self {
        Error::Other(error.into())
    }
}

impl From<&str> for Error {
    fn from(error: &str) -> Self {
        Error::Other(error.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_command_is_run_again_by_its_name() {
        assert_eq!(Command::Setup.run_again(), "run setup again");
        assert_eq!(Command::NewKey.run_again(), "run setup --new-key again");
        assert_eq!(Command::Uninstall.run_again(), "run uninstall --remove-device again");
        assert_eq!(Command::Scan.run_again(), "run scan again");
        assert_eq!(Command::Test.run_again(), "run test again");
        // The app has a menu item, not a command.
        assert_eq!(
            Command::UninstallApp.run_again(),
            "choose \"Uninstall…\" in the menu again, with the check box for the device"
        );
        assert!(Command::Uninstall.is_uninstall() && Command::UninstallApp.is_uninstall());
        assert!(!Command::Setup.is_uninstall() && !Command::NewKey.is_uninstall());
        // The flags of the command line.
        assert_eq!(Command::setup(false), Command::Setup);
        assert_eq!(Command::setup(true), Command::NewKey);
        assert_eq!(Command::uninstall(false), Command::Uninstall);
        assert_eq!(Command::uninstall(true), Command::UninstallApp);
    }

    #[test]
    fn unsettled_state_says_what_to_do() {
        let unsettled = |state: &str, locked_down, command| {
            Error::Unsettled {
                state: state.into(),
                locked_down,
                command,
            }
            .to_string()
        };
        assert_eq!(
            unsettled("connecting", false, Command::Setup),
            "Mullvad is connecting: wait until it is connected (or disconnected), then run setup again"
        );
        let locked = unsettled("disconnected with lockdown mode on", true, Command::Scan);
        assert!(locked.ends_with("connect it, then run scan again"), "{locked}");
        // The advice follows the flag, not the words of the state.
        let unknown = unsettled("in the unknown state \"lockdown\"", false, Command::Scan);
        assert!(unknown.contains(": wait until"), "{unknown}");
        let error = unsettled("in an error state that blocks traffic", false, Command::Test);
        assert!(
            error.starts_with("Mullvad is in an error state that blocks traffic: wait"),
            "{error}"
        );
    }

    #[test]
    fn only_a_refusal_with_4xx_is_not_done() {
        let refused = |status| Error::Refused {
            status,
            message: format!("Mullvad refused POST /accounts/v1/devices ({status}): no"),
        };
        assert!(refused(400).not_done() && refused(404).not_done());
        // A 5xx, or no reply: the call can have happened.
        assert!(!refused(503).not_done());
        assert!(!Error::from("no reply").not_done());
        assert_eq!(
            refused(400).to_string(),
            "Mullvad refused POST /accounts/v1/devices (400): no"
        );
    }

    #[test]
    fn errors_show_their_text() {
        assert_eq!(Error::NoHandshake.to_string(), "no handshake");
        assert_eq!(Error::NoKey.to_string(), "no key; run: mullvad-relay-picker setup");
        let advised = Error::Advised {
            error: "no tunnel".into(),
            advice: "Run setup again.".into(),
        };
        assert_eq!(advised.to_string(), "no tunnel. Run setup again.");
        assert_eq!(Error::from(String::from("no reply")).to_string(), "no reply");
    }
}
