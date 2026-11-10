// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Thread-local log capture for diagnostic tests over `crypto::reference::Reference`.

use busbar_plugin_sdk::host::level;

use crate::crypto::reference::take_lines;

pub(crate) const DEBUG: u32 = level::DEBUG;
pub(crate) const WARN: u32 = level::WARN;

pub(crate) struct Log {
    max: u32,
    lines: std::cell::RefCell<Vec<String>>,
}

impl Log {
    /// Captures log lines at or more severe than `max` (lower `host::level` values are more severe).
    pub(crate) fn new(max: u32) -> Self {
        Self {
            max,
            lines: std::cell::RefCell::new(Vec::new()),
        }
    }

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

    pub(crate) fn messages(&self) -> Vec<String> {
        self.lines.borrow().clone()
    }
}
