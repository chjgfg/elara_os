#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum QosClass {
    Interactive,
    UserInitiated,
    Default,
    Utility,
    Background,
}

impl QosClass {
    pub const ALL: [Self; 5] = [
        Self::Interactive,
        Self::UserInitiated,
        Self::Default,
        Self::Utility,
        Self::Background,
    ];
    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

impl std::fmt::Display for QosClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Interactive => "Interactive",
            Self::UserInitiated => "UserInitiated",
            Self::Default => "Default",
            Self::Utility => "Utility",
            Self::Background => "Background",
        })
    }
}
