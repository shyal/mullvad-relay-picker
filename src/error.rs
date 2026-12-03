//! The command that runs, for the advice in an error, and the errors that a
//! caller acts on. Any other error is a boxed one (`Res`).

use crate::mullvad;
use std::fmt;

/// The command that the user ran, for the advice in an error. main.rs makes it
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

/// An error that a caller acts on, or that has the advice for the command in it.
/// Each one is a single line: the menu bar app shows only the last line of the
/// output.
#[derive(Debug)]
pub enum Error {
    /// The Mullvad API answered with a status that is not 2xx. `message` names
    /// the call. Any other error of a call has no reply: then the call can have
    /// happened.
    Refused { status: u16, message: String },
    /// The relay gave no WireGuard handshake in time.
    NoHandshake,
    /// Mullvad is in a state that is neither connected nor off, for a command
    /// that needs one of the two. `state` is the text of `mullvad::State::Unsettled`.
    Unsettled { state: String, command: Command },
    /// No key file that can be read: setup has not run.
    NoKey,
    /// An error, and after it the advice for the command that was run (see
    /// `key::tunnel_advice`). Nothing more is added to it.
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
            Error::Unsettled { state, command } => {
                let wait = if mullvad::locked_down(state) {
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
    }

    #[test]
    fn unsettled_state_says_what_to_do() {
        let unsettled = |state: &str, command| {
            Error::Unsettled {
                state: state.into(),
                command,
            }
            .to_string()
        };
        assert_eq!(
            unsettled("connecting", Command::Setup),
            "Mullvad is connecting: wait until it is connected (or disconnected), then run setup again"
        );
        let locked = unsettled("disconnected with lockdown mode on", Command::Scan);
        assert!(locked.ends_with("connect it, then run scan again"), "{locked}");
        let error = unsettled("in an error state that blocks traffic", Command::Test);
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
