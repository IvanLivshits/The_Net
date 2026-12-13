use std::fmt::Write;

use qrcode::{Color, EcLevel, QrCode};
use serde::Serialize;

pub const QUIET_ZONE: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Qr {
    pub size: usize,
    pub path: String,
}

pub fn of_invite(invite: &str) -> Option<Qr> {
    let content: String = invite.chars().filter(|char| *char != '-').collect();
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M).ok()?;
    let width = code.width();
    let dark: Vec<bool> = code
        .into_colors()
        .into_iter()
        .map(|color| color == Color::Dark)
        .collect();

    let mut path = String::new();
    for (y, row) in dark.chunks(width).enumerate() {
        let mut x = 0;
        while x < width {
            let run = row[x..].iter().take_while(|dark| **dark).count();
            if run == 0 {
                x += 1;
                continue;
            }
            let _ = write!(
                path,
                "M{} {}h{run}v1h-{run}z",
                x + QUIET_ZONE,
                y + QUIET_ZONE
            );
            x += run;
        }
    }
    Some(Qr {
        size: width + 2 * QUIET_ZONE,
        path,
    })
}
