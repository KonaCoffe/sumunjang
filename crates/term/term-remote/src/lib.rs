//! Sumunjang's own remote desktop: a small protocol, a tile-diff frame codec, and an agent that shares one machine's screen.
//!
//! It runs over any ordered byte pipe. Sumunjang starts the agent on the target through an SSH channel, so SSH supplies
//! authentication and encryption and no relay server or open port is needed.

pub mod agent;
pub mod clip;
pub mod codec;
pub mod flow;
pub mod moves;
pub mod scale;
pub mod update;
pub mod view;
pub mod watchdog;
pub mod wire;

#[cfg(windows)]
pub mod vdisplay;
#[cfg(windows)]
pub mod win;
