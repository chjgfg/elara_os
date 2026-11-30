//! Snapshot of the actual registered interrupt sources, with no I/O effects.
use super::Error;

pub const MESSAGE_BASE: u8 = 0x60;
pub const MESSAGE_SLOTS: u8 = 8;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Intx(u8),
    Message(u8),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    SharedIntx { line: u8 },
    Message { slot: u8 },
    Unowned,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Routing {
    lines: u16,
    messages: u8,
}
impl Routing {
    pub const fn empty() -> Self {
        Self {
            lines: 0,
            messages: 0,
        }
    }
    /// Shared INTx lines are a union. Each MSI/MSI-X slot has one owner.
    pub fn include(&mut self, source: Source) -> Result<(), Error> {
        match source {
            Source::Intx(line) if (3..16).contains(&line) => {
                self.lines |= 1u16 << line;
            }
            Source::Message(slot) if slot < MESSAGE_SLOTS => {
                let bit = 1u8 << slot;
                if self.messages & bit != 0 {
                    return Err(Error::Conflict);
                }
                self.messages |= bit;
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
    /// Timer IRQ0 is owned by the userspace kernel, independently of devices.
    pub fn pic_masks(self, timer: bool) -> [u8; 2] {
        let mut enabled = self.lines;
        if timer {
            enabled |= 1;
        }
        if enabled & 0xff00 != 0 {
            enabled |= 1 << 2;
        }
        [!(enabled as u8), !((enabled >> 8) as u8)]
    }
    pub fn dispatch(self, vector: u8) -> Dispatch {
        if (35..48).contains(&vector) {
            let line = vector - 32;
            if self.lines & (1u16 << line) != 0 {
                return Dispatch::SharedIntx { line };
            }
        } else if (MESSAGE_BASE..MESSAGE_BASE + MESSAGE_SLOTS).contains(&vector) {
            let slot = vector - MESSAGE_BASE;
            if self.messages & (1u8 << slot) != 0 {
                return Dispatch::Message { slot };
            }
        }
        Dispatch::Unowned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_snapshot_masks_all_devices_and_separates_timer_ownership() {
        let r = Routing::empty();
        assert_eq!(r.pic_masks(false), [255, 255]);
        assert_eq!(r.pic_masks(true), [254, 255]);
        for vector in 0..=255 {
            assert_eq!(r.dispatch(vector), Dispatch::Unowned);
        }
    }
    #[test]
    fn multiple_intx_lines_and_shared_lines_preserve_both_pic_masks() {
        let mut r = Routing::empty();
        for line in [5, 11, 14, 11] {
            r.include(Source::Intx(line)).unwrap();
        }
        assert_eq!(r.pic_masks(true), [0xda, 0xb7]);
        assert_eq!(r.pic_masks(false), [0xdb, 0xb7]);
        for line in [5, 11, 14] {
            assert_eq!(r.dispatch(32 + line), Dispatch::SharedIntx { line });
        }
        assert_eq!(r.dispatch(32 + 10), Dispatch::Unowned);
        assert_eq!(r.dispatch(32 + 2), Dispatch::Unowned);
    }
    #[test]
    fn each_message_vector_selects_its_exact_slot_while_intx_is_live() {
        let mut r = Routing::empty();
        r.include(Source::Intx(11)).unwrap();
        for slot in [0, 3, 7] {
            r.include(Source::Message(slot)).unwrap();
        }
        for slot in [0, 3, 7] {
            assert_eq!(r.dispatch(MESSAGE_BASE + slot), Dispatch::Message { slot });
        }
        assert_eq!(r.dispatch(43), Dispatch::SharedIntx { line: 11 });
        assert_eq!(r.dispatch(MESSAGE_BASE + 1), Dispatch::Unowned);
        assert_eq!(r.pic_masks(true), [0xfa, 0xf7]);
    }
    #[test]
    fn invalid_or_duplicate_message_sources_leave_the_snapshot_unchanged() {
        let mut r = Routing::empty();
        r.include(Source::Message(2)).unwrap();
        let before = r;
        assert_eq!(r.include(Source::Message(2)), Err(Error::Conflict));
        for source in [
            Source::Intx(0),
            Source::Intx(1),
            Source::Intx(2),
            Source::Intx(16),
            Source::Intx(255),
            Source::Message(8),
            Source::Message(255),
        ] {
            assert_eq!(r.include(source), Err(Error::Invalid));
            assert_eq!(r, before);
        }
    }
    #[test]
    fn rebuilt_snapshot_revokes_only_removed_sources_and_keeps_shared_line() {
        let mut before = Routing::empty();
        for source in [
            Source::Intx(11),
            Source::Intx(11),
            Source::Message(0),
            Source::Message(4),
        ] {
            before.include(source).unwrap();
        }
        let mut after = Routing::empty();
        for source in [Source::Intx(11), Source::Message(4)] {
            after.include(source).unwrap();
        }
        assert_eq!(after.dispatch(43), before.dispatch(43));
        assert_eq!(after.dispatch(100), Dispatch::Message { slot: 4 });
        assert_eq!(after.dispatch(96), Dispatch::Unowned);
        assert_eq!(after.pic_masks(true), before.pic_masks(true));
    }
    #[test]
    fn all_valid_lines_and_message_slots_never_alias_timer_or_other_vectors() {
        let mut r = Routing::empty();
        for line in 3..16 {
            r.include(Source::Intx(line)).unwrap();
        }
        for slot in 0..8 {
            r.include(Source::Message(slot)).unwrap();
        }
        assert_eq!(r.pic_masks(true), [2, 0]);
        for vector in 0..=255 {
            let expected = if (35..48).contains(&vector) {
                Dispatch::SharedIntx { line: vector - 32 }
            } else if (96..104).contains(&vector) {
                Dispatch::Message { slot: vector - 96 }
            } else {
                Dispatch::Unowned
            };
            assert_eq!(r.dispatch(vector), expected);
        }
    }
}
