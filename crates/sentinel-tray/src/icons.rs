use crate::state::HealthState;
use tray_icon::Icon;

/// Procedurally renders a crisp 32x32 RGBA shield icon for the given health state.
pub fn shield_icon(state: HealthState) -> Icon {
    let size: u32 = 32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    let (fill, rim): ([u8; 4], [u8; 4]) = match state {
        HealthState::Green => ([34, 197, 94, 255], [21, 128, 61, 255]),
        HealthState::Orange => ([245, 158, 11, 255], [180, 83, 9, 255]),
        HealthState::Red => ([239, 68, 68, 255], [153, 27, 27, 255]),
        HealthState::Gray => ([148, 163, 184, 255], [71, 85, 105, 255]),
    };

    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 + 0.5) / size as f32; // 0..1
            let ny = (y as f32 + 0.5) / size as f32; // 0..1
            let dx = (nx - 0.5).abs();

            // Shield half-width as a function of y
            let inside_y = (0.09..=0.92).contains(&ny);
            let max_dx = if ny < 0.16 {
                0.38 * ((ny - 0.06) / 0.10).clamp(0.0, 1.0)
            } else if ny < 0.54 {
                0.39
            } else {
                // Taper smoothly to a point at ny = 0.92
                let t = ((ny - 0.54) / 0.38).clamp(0.0, 1.0);
                0.39 * (1.0 - t * t)
            };

            let idx = ((y * size + x) * 4) as usize;
            if inside_y && dx <= max_dx {
                let border = (max_dx - dx) < 0.055 || ny < 0.145 || ny > 0.875;
                let mut px = if border { rim } else { fill };

                // Draw crisp inner status glyph (white)
                let glyph = match state {
                    HealthState::Green => {
                        // Checkmark
                        let d1 = dist_to_segment(nx, ny, 0.31, 0.52, 0.45, 0.66);
                        let d2 = dist_to_segment(nx, ny, 0.45, 0.66, 0.70, 0.37);
                        d1 < 0.048 || d2 < 0.048
                    }
                    HealthState::Orange => {
                        // Exclamation mark
                        let stem = dist_to_segment(nx, ny, 0.50, 0.30, 0.50, 0.54) < 0.048;
                        let dot = ((nx - 0.50).powi(2) + (ny - 0.67).powi(2)).sqrt() < 0.052;
                        stem || dot
                    }
                    HealthState::Red => {
                        // Cross X
                        let d1 = dist_to_segment(nx, ny, 0.34, 0.35, 0.66, 0.65);
                        let d2 = dist_to_segment(nx, ny, 0.66, 0.35, 0.34, 0.65);
                        d1 < 0.048 || d2 < 0.048
                    }
                    HealthState::Gray => {
                        // Horizontal dash
                        dist_to_segment(nx, ny, 0.33, 0.50, 0.67, 0.50) < 0.048
                    }
                };

                if glyph {
                    px = [255, 255, 255, 255];
                }
                rgba[idx..idx + 4].copy_from_slice(&px);
            }
        }
    }

    Icon::from_rgba(rgba, size, size).expect("valid RGBA icon buffer")
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let apx = px - ax;
    let apy = py - ay;
    let ab_len2 = abx * abx + aby * aby;
    let t = if ab_len2 > 0.0 {
        ((apx * abx + apy * aby) / ab_len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = ax + t * abx;
    let cy = ay + t * aby;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}
