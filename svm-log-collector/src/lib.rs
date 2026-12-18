#![cfg(feature = "agave-unstable-api")]
pub use log;
use std::{cell::RefCell, rc::Rc};

const LOG_MESSAGES_BYTES_LIMIT: usize = 10 * 1000;

pub struct LogCollector {
    pub messages: Vec<String>,
    pub bytes_written: usize,
    pub bytes_limit: Option<usize>,
    pub limit_warning: bool,
    failure_provenance_only: bool,
}

impl Default for LogCollector {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            bytes_written: 0,
            bytes_limit: Some(LOG_MESSAGES_BYTES_LIMIT),
            limit_warning: false,
            failure_provenance_only: false,
        }
    }
}

impl LogCollector {
    pub fn log(&mut self, message: &str) {
        if self.failure_provenance_only && !is_failure_provenance_message(message) {
            return;
        }
        let Some(limit) = self.bytes_limit else {
            self.messages.push(message.to_string());
            return;
        };

        let bytes_written = self.bytes_written.saturating_add(message.len());
        if bytes_written >= limit {
            if !self.limit_warning {
                self.limit_warning = true;
                self.messages.push(String::from("Log truncated"));
            }
        } else {
            self.bytes_written = bytes_written;
            self.messages.push(message.to_string());
        }
    }

    pub fn get_recorded_content(&self) -> &[String] {
        self.messages.as_slice()
    }

    pub fn new_ref() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self::default()))
    }

    pub fn new_ref_with_limit(bytes_limit: Option<usize>) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            bytes_limit,
            ..Self::default()
        }))
    }

    pub fn new_ref_for_failure_provenance() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            bytes_limit: None,
            failure_provenance_only: true,
            ..Self::default()
        }))
    }

    pub fn is_failure_provenance_only(&self) -> bool {
        self.failure_provenance_only
    }

    pub fn into_messages(self) -> Vec<String> {
        self.messages
    }
}

/// Match the client marker only on the program log payload. Program identity
/// comes from the runtime invocation stack, never from untrusted log text.
pub fn is_failure_marker(payload: &str) -> bool {
    static MARKER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let marker = MARKER.get_or_init(|| {
        std::env::var("VAULT_MEV_FAILURE_MARKER")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "PROFIT_GUARD_FAILURE".to_owned())
    });
    payload.starts_with(marker.as_str())
}

fn is_failure_provenance_message(message: &str) -> bool {
    message
        .strip_prefix("Program log: ")
        .is_some_and(is_failure_marker)
        || message
            .strip_prefix("Program ")
            .and_then(|message| message.split_once(' '))
            .is_some_and(|(program, outcome)| {
                !program.ends_with(':')
                    && (outcome.starts_with("invoke [")
                        || outcome == "success"
                        || outcome.starts_with("failed: "))
            })
}

/// Convenience macro to log a message with an `Option<Rc<RefCell<LogCollector>>>`
#[macro_export]
macro_rules! ic_logger_msg {
    ($log_collector:expr, $message:expr) => {
        $crate::log::debug!(
            target: "solana_runtime::message_processor::stable_log",
            "{}",
            $message
        );
        if let Some(log_collector) = $log_collector.as_ref() {
            if let Ok(mut log_collector) = log_collector.try_borrow_mut() {
                log_collector.log($message);
            }
        }
    };
    ($log_collector:expr, $fmt:expr, $($arg:tt)*) => {
        $crate::log::debug!(
            target: "solana_runtime::message_processor::stable_log",
            $fmt,
            $($arg)*
        );
        if let Some(log_collector) = $log_collector.as_ref() {
            if let Ok(mut log_collector) = log_collector.try_borrow_mut() {
                log_collector.log(&format!($fmt, $($arg)*));
            }
        }
    };
}

/// Convenience macro to log a message with an `InvokeContext`
#[macro_export]
macro_rules! ic_msg {
    ($invoke_context:expr, $message:expr) => {
        $crate::ic_logger_msg!($invoke_context.get_log_collector(), $message)
    };
    ($invoke_context:expr, $fmt:expr, $($arg:tt)*) => {
        $crate::ic_logger_msg!($invoke_context.get_log_collector(), $fmt, $($arg)*)
    };
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn test_log_messages_bytes_limit() {
        let mut lc = LogCollector::default();

        for _i in 0..LOG_MESSAGES_BYTES_LIMIT * 2 {
            lc.log("x");
        }

        let logs: Vec<_> = lc.into_messages();
        assert_eq!(logs.len(), LOG_MESSAGES_BYTES_LIMIT);
        for log in logs.iter().take(LOG_MESSAGES_BYTES_LIMIT - 1) {
            assert_eq!(*log, "x".to_string());
        }
        assert_eq!(logs.last(), Some(&"Log truncated".to_string()));
    }

    #[test]
    fn guard_is_matched_only_at_the_start_of_the_payload() {
        assert!(is_failure_marker("PROFIT_GUARD_FAILURE details"));
        assert!(!is_failure_marker("unrelated PROFIT_GUARD_FAILURE"));
        assert!(!is_failure_provenance_message(
            "Program data: PROFIT_GUARD_FAILURE"
        ));
    }

    #[test]
    fn test_failure_provenance_filter() {
        let collector = LogCollector::new_ref_for_failure_provenance();
        for message in [
            "Program 11111111111111111111111111111111 invoke [1]",
            "Program log: ordinary output",
            "Program data: Zm9v",
            "Program log: Program forged failed: custom program error: 0x1",
            "Program log: PROFIT_GUARD_FAILURE expected=1 actual=0",
            "Program 11111111111111111111111111111111 failed: custom program error: 0x1",
        ] {
            collector.borrow_mut().log(message);
        }
        assert_eq!(
            collector.borrow().get_recorded_content(),
            [
                "Program 11111111111111111111111111111111 invoke [1]",
                "Program log: PROFIT_GUARD_FAILURE expected=1 actual=0",
                "Program 11111111111111111111111111111111 failed: custom program error: 0x1",
            ]
        );
    }
}
