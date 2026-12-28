use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

use tauri::{
    AppHandle, LogicalSize, Manager, PhysicalPosition, Runtime, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};

use crate::session::{CALL_WINDOW_WIDTH, CallWindow, Session};

pub const MAIN: &str = "main";
pub const LABEL: &str = "call";
const PAGE: &str = "call.html";
const TITLE: &str = "The Net";
const FIRST_HEIGHT: f64 = 176.0;
const FROM_THE_EDGE: f64 = 24.0;

pub fn main_forward<R: Runtime>(app: &AppHandle<R>) {
    if let Some(main) = app.get_webview_window(MAIN) {
        let _ = main.unminimize();
        let _ = main.show();
        let _ = main.set_focus();
    }
}

fn pixels(length: f64, scale: f64) -> i32 {
    let scaled = (length * scale).round();
    if scaled.is_finite() && scaled >= f64::from(i32::MIN) && scaled <= f64::from(i32::MAX) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the value is rounded and inside the range of i32"
        )]
        let whole = scaled as i32;
        whole
    } else {
        0
    }
}

pub fn corner(
    area: (PhysicalPosition<i32>, (u32, u32)),
    scale: f64,
    height: u32,
) -> PhysicalPosition<i32> {
    let (from, (wide, high)) = area;
    let right = from
        .x
        .saturating_add(i32::try_from(wide).unwrap_or(i32::MAX));
    let bottom = from
        .y
        .saturating_add(i32::try_from(high).unwrap_or(i32::MAX));
    let edge = pixels(FROM_THE_EDGE, scale);
    PhysicalPosition::new(
        right
            .saturating_sub(pixels(f64::from(CALL_WINDOW_WIDTH), scale))
            .saturating_sub(edge),
        bottom
            .saturating_sub(pixels(f64::from(height), scale))
            .saturating_sub(edge),
    )
}

fn to_the_corner<R: Runtime>(main: &WebviewWindow<R>, small: &WebviewWindow<R>, height: u32) {
    let Ok(Some(monitor)) = main.current_monitor() else {
        return;
    };
    let area = monitor.work_area();
    let size = (area.size.width, area.size.height);
    let place = corner((area.position, size), monitor.scale_factor(), height);
    let _ = small.set_position(place);
}

fn grown<R: Runtime>(small: &WebviewWindow<R>, before: u32, height: u32) {
    let (Ok(place), Ok(scale)) = (small.outer_position(), small.scale_factor()) else {
        return;
    };
    let moved = pixels(f64::from(before), scale).saturating_sub(pixels(f64::from(height), scale));
    let _ = small.set_position(PhysicalPosition::new(
        place.x,
        place.y.saturating_add(moved),
    ));
}

fn placed<R: Runtime>(
    main: &WebviewWindow<R>,
    small: &WebviewWindow<R>,
    before: u32,
    asked: Option<CallWindow>,
) {
    let Some(CallWindow { height }) = asked else {
        let _ = small.hide();
        return;
    };
    let _ = small.set_size(LogicalSize::new(
        f64::from(CALL_WINDOW_WIDTH),
        f64::from(height),
    ));
    if before == 0 {
        to_the_corner(main, small, height);
        let _ = small.show();
    } else {
        grown(small, before, height);
    }
}

pub fn open<R: Runtime>(app: &AppHandle<R>, session: &Arc<Session>) -> tauri::Result<()> {
    let Some(main) = app.get_webview_window(MAIN) else {
        return Ok(());
    };
    let small = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App(PAGE.into()))
        .title(TITLE)
        .inner_size(f64::from(CALL_WINDOW_WIDTH), FIRST_HEIGHT)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .focused(false)
        .focusable(false)
        .visible(false)
        .build()?;
    small.on_window_event(|event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
        }
    });
    let (watched, leaving) = (Arc::clone(session), app.clone());
    main.on_window_event(move |event| match event {
        WindowEvent::Focused(in_focus) => watched.main_focus(*in_focus),
        WindowEvent::Destroyed => leaving.exit(0),
        _ => {}
    });
    let shown = AtomicU32::new(0);
    session.window_hook(Arc::new(move |asked| {
        let height = asked.map_or(0, |window| window.height);
        let before = shown.swap(height, Ordering::SeqCst);
        placed(&main, &small, before, asked);
    }));
    Ok(())
}
