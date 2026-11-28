// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The SigV4 diagnostic assertions read the lines the recipe logs through its `Env`: the
//! reference environment keeps them in a thread-local, so a capture is the lines logged on this
//! thread while its closure runs.

use busbar_plugin_sdk::host::level;

use crate::crypto::reference::take_lines;

/// The most verbose level (everything is kept).
pub(crate) const DEBUG: u32 = level::DEBUG;
/// Warnings and errors only.
pub(crate) const WARN: u32 = level::WARN;

/// A capture of the lines logged at or above (as severe as) one level.
pub(crate) struct Log {
    max: u32,
    lines: std::cell::RefCell<Vec<String>>,
}

impl Log {
    /// Keep lines no less severe than `max` (`host::level`: a lower number is more severe).
    pub(crate) fn new(max: u32) -> Self {
        Self {
            max,
            lines: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// Run `f`, keeping the lines it logged.
    pub(crate) fn capture<R>(&self, f: impl FnOnce() -> R) -> R {
        let _ = take_lines();
        let out = f();
        let kept = take_lines()
            .into_iter()
            .filter(|(at, _)| *at <= self.max)
            .map(|(_, line)| line);
        self.lines.borrow_mut().extend(kept);
        out
    }

    /// The captured lines, in order.
    pub(crate) fn messages(&self) -> Vec<String> {
        self.lines.borrow().clone()
    }
}
