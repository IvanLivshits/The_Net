use anyhow::{Result, anyhow};
use qrcode::{Color, EcLevel, QrCode};

pub const QUIET_ZONE: usize = 4;

const BOTH: char = '█';
const TOP: char = '▀';
const BOTTOM: char = '▄';
const NONE: char = ' ';

pub struct Matrix {
    width: usize,
    dark: Vec<bool>,
}

impl Matrix {
    pub fn of(invite: &str) -> Result<Self> {
        let content: String = invite.chars().filter(|char| *char != '-').collect();
        let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M)
            .map_err(|error| anyhow!("the invite does not fit a QR code: {error}"))?;
        Ok(Self {
            width: code.width(),
            dark: code
                .into_colors()
                .into_iter()
                .map(|color| color == Color::Dark)
                .collect(),
        })
    }

    fn is_dark(&self, x: usize, y: usize) -> bool {
        let inside = |at: usize| (QUIET_ZONE..QUIET_ZONE + self.width).contains(&at);
        inside(x)
            && inside(y)
            && self
                .dark
                .get((y - QUIET_ZONE) * self.width + (x - QUIET_ZONE))
                .copied()
                .unwrap_or(false)
    }

    pub fn draw(&self, invert: bool) -> String {
        let size = self.width + 2 * QUIET_ZONE;
        let lit = |x, y| y < size && self.is_dark(x, y) == invert;

        let mut text = String::new();
        for y in (0..size).step_by(2) {
            for x in 0..size {
                text.push(match (lit(x, y), lit(x, y + 1)) {
                    (true, true) => BOTH,
                    (true, false) => TOP,
                    (false, true) => BOTTOM,
                    (false, false) => NONE,
                });
            }
            text.push('\n');
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use qrcode::{Color, EcLevel, QrCode, Version};

    use super::{BOTH, BOTTOM, Matrix, NONE, QUIET_ZONE, TOP};

    const INVITE: &str = "tni_ahfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cf7a-tr4y";
    const WIDTH: usize = 41;
    const SIZE: usize = WIDTH + 2 * QUIET_ZONE;

    fn content() -> String {
        INVITE.replace('-', "")
    }

    fn halves(text: &str) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in text.lines() {
            let (mut top, mut bottom) = (Vec::new(), Vec::new());
            for char in line.chars() {
                top.push(char == BOTH || char == TOP);
                bottom.push(char == BOTH || char == BOTTOM);
                assert!([BOTH, TOP, BOTTOM, NONE].contains(&char), "{char:?}");
            }
            rows.push(top);
            rows.push(bottom);
        }
        rows
    }

    #[test]
    fn the_code_of_an_invite_holds_92_characters_in_version_6_at_level_m() {
        let code = QrCode::with_error_correction_level(content().as_bytes(), EcLevel::M).unwrap();
        let matrix = Matrix::of(INVITE).unwrap();

        assert_eq!(content().len(), 92);
        assert_eq!(code.version(), Version::Normal(6));
        assert_eq!(code.error_correction_level(), EcLevel::M);
        assert_eq!(matrix.width, WIDTH);
        let dark: Vec<bool> = code
            .to_colors()
            .into_iter()
            .map(|color| color == Color::Dark)
            .collect();
        assert_eq!(matrix.dark, dark);
        assert_eq!(matrix.dark.len(), WIDTH * WIDTH);
    }

    #[test]
    fn an_invite_with_a_relay_fits_version_8_or_9_and_draws_in_one_width() {
        for (length, version, width) in [(104, 6, 41), (139, 8, 49), (158, 9, 53)] {
            let invite = format!("tni_{}", "a".repeat(length - 4));
            let code = QrCode::with_error_correction_level(invite.as_bytes(), EcLevel::M).unwrap();
            let matrix = Matrix::of(&invite).unwrap();

            assert_eq!(code.version(), Version::Normal(version));
            assert_eq!(matrix.width, width);
            let size = width + 2 * QUIET_ZONE;
            let drawn = matrix.draw(false);
            assert_eq!(drawn.lines().count(), size.div_ceil(2));
            assert!(drawn.lines().all(|line| line.chars().count() == size));
            assert!(size <= 80, "{size}");
        }
    }

    #[test]
    fn the_dashes_of_the_text_do_not_change_the_code() {
        let with = Matrix::of(INVITE).unwrap();
        let without = Matrix::of(&content()).unwrap();
        let other = Matrix::of(&content().replace("ahfj", "bhfj")).unwrap();

        assert_eq!(with.dark, without.dark);
        assert_ne!(with.dark, other.dark);
    }

    #[test]
    fn the_drawing_has_a_quiet_zone_of_4_modules_and_lines_of_one_width() {
        let drawn = Matrix::of(INVITE).unwrap().draw(false);

        assert!(drawn.ends_with('\n'));
        assert_eq!(drawn.lines().count(), SIZE.div_ceil(2));
        for line in drawn.lines() {
            assert_eq!(line.chars().count(), SIZE, "{line:?}");
        }
        let rows = halves(&drawn);
        for (y, row) in rows.iter().enumerate().take(SIZE) {
            for (x, lit) in row.iter().enumerate() {
                let inside = |at: usize| (QUIET_ZONE..QUIET_ZONE + WIDTH).contains(&at);
                if !inside(x) || !inside(y) {
                    assert!(lit, "{x} {y}");
                }
            }
        }
        assert!(rows[SIZE].iter().all(|lit| !lit));
    }

    #[test]
    fn a_dark_module_is_not_lit_and_the_inverted_drawing_lights_it() {
        let matrix = Matrix::of(INVITE).unwrap();
        let plain = halves(&matrix.draw(false));
        let inverted = halves(&matrix.draw(true));

        let mut dark = 0;
        for y in 0..SIZE {
            for x in 0..SIZE {
                let inside = |at: usize| (QUIET_ZONE..QUIET_ZONE + WIDTH).contains(&at);
                let module = inside(x)
                    && inside(y)
                    && matrix.dark[(y - QUIET_ZONE) * WIDTH + (x - QUIET_ZONE)];
                dark += usize::from(module);

                assert_eq!(plain[y][x], !module, "{x} {y}");
                assert_eq!(inverted[y][x], module, "{x} {y}");
            }
        }
        assert!(dark > WIDTH * WIDTH / 3, "{dark}");
        assert!(inverted[SIZE].iter().all(|lit| !lit));
    }

    #[test]
    fn the_corners_of_the_code_hold_the_finder_patterns() {
        let matrix = Matrix::of(INVITE).unwrap();
        let finder = |left: usize, top: usize| {
            (0..7).all(|step| {
                matrix.is_dark(left + step, top)
                    && matrix.is_dark(left + step, top + 6)
                    && matrix.is_dark(left, top + step)
                    && matrix.is_dark(left + 6, top + step)
            }) && !matrix.is_dark(left + 1, top + 1)
                && matrix.is_dark(left + 3, top + 3)
        };
        let far = QUIET_ZONE + WIDTH - 7;

        assert!(finder(QUIET_ZONE, QUIET_ZONE));
        assert!(finder(far, QUIET_ZONE));
        assert!(finder(QUIET_ZONE, far));
        assert!(!finder(far, far));
        assert!(!matrix.is_dark(QUIET_ZONE - 1, QUIET_ZONE));
        assert!(!matrix.is_dark(QUIET_ZONE + WIDTH, QUIET_ZONE));
        assert!(!matrix.is_dark(0, 0));
    }

    #[test]
    fn text_that_is_too_long_for_a_code_is_an_error() {
        let error = Matrix::of(&"a".repeat(8000)).err().unwrap();

        assert!(
            error
                .to_string()
                .starts_with("the invite does not fit a QR code"),
            "{error}"
        );
    }
}
