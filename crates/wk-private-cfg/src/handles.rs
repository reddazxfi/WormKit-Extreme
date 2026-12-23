//! Tagged fake `HKEY` handle table + real-ancestor tracking for `wkExPrivateCfg`.
//!
//! - Virtual handles carry the `0x574B_0000` ("WK") tag in bits 16..31 and a
//!   1-based slot index in bits 0..15, allowing an O(1) lock-free pass-through
//!   check on every real Win32 Registry call.
//! - Real ancestor handles (`HKCU\Software` and `HKCU\Software\Team17SoftwareLTD`)
//!   are tracked so MFC-style step-by-step opens (`HKCU` -> `software` ->
//!   `Team17SoftwareLTD` -> `WormsArmageddon` -> `Options`) are intercepted cleanly.

use core::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::Registry::HKEY;

pub const FAKE_HKEY_TAG: usize = 0x574B_0000;
pub const FAKE_HKEY_MASK: usize = 0xFFFF_0000;
pub const MAX_FAKE_HANDLES: usize = 1024;

static ANCESTOR_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn is_fake_hkey(h: HKEY) -> bool {
    let raw = h as usize;
    (raw & FAKE_HKEY_MASK) == FAKE_HKEY_TAG && (raw & 0xFFFF) != 0
}

#[inline]
pub fn has_tracked_ancestors() -> bool {
    ANCESTOR_COUNT.load(Ordering::Acquire) != 0
}

pub struct HandleTable {
    slots: Vec<Option<String>>,
    /// Real `HKEY` handles opened on `HKCU\Software` or `HKCU\Software\Team17SoftwareLTD`.
    ancestors: Vec<(usize, String)>,
}

impl Default for HandleTable {
    fn default() -> Self {
        Self {
            slots: Vec::with_capacity(64),
            ancestors: Vec::with_capacity(8),
        }
    }
}

impl HandleTable {
    pub fn alloc(&mut self, rel_path: String) -> Option<HKEY> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(rel_path);
                return Some((FAKE_HKEY_TAG | (idx + 1)) as HKEY);
            }
        }
        if self.slots.len() >= MAX_FAKE_HANDLES {
            return None;
        }
        let idx = self.slots.len();
        self.slots.push(Some(rel_path));
        Some((FAKE_HKEY_TAG | (idx + 1)) as HKEY)
    }

    pub fn get(&self, h: HKEY) -> Option<&str> {
        if !is_fake_hkey(h) {
            return None;
        }
        let idx = ((h as usize) & 0xFFFF).checked_sub(1)?;
        self.slots.get(idx)?.as_deref()
    }

    pub fn close(&mut self, h: HKEY) -> bool {
        if !is_fake_hkey(h) {
            return false;
        }
        let Some(idx) = ((h as usize) & 0xFFFF).checked_sub(1) else {
            return false;
        };
        if let Some(slot) = self.slots.get_mut(idx) {
            slot.take().is_some()
        } else {
            false
        }
    }

    pub fn track_ancestor(&mut self, h: HKEY, norm_lower_path: String) {
        let raw = h as usize;
        if raw == 0 {
            return;
        }
        if let Some(existing) = self.ancestors.iter_mut().find(|(k, _)| *k == raw) {
            existing.1 = norm_lower_path;
        } else {
            self.ancestors.push((raw, norm_lower_path));
        }
        ANCESTOR_COUNT.store(self.ancestors.len(), Ordering::Release);
    }

    pub fn get_ancestor(&self, h: HKEY) -> Option<&str> {
        let raw = h as usize;
        self.ancestors
            .iter()
            .find(|(k, _)| *k == raw)
            .map(|(_, p)| p.as_str())
    }

    pub fn untrack_ancestor(&mut self, h: HKEY) {
        let raw = h as usize;
        let before = self.ancestors.len();
        self.ancestors.retain(|(k, _)| *k != raw);
        if self.ancestors.len() != before {
            ANCESTOR_COUNT.store(self.ancestors.len(), Ordering::Release);
        }
    }
}
