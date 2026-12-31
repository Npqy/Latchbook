mod crypto;
mod gui;
mod ime;
mod signals;
mod storage;
mod vault;

use eframe::egui;
use std::path::PathBuf;

fn native_options() -> eframe::NativeOptions {
    #[cfg(target_os = "android")]
    let viewport = egui::ViewportBuilder::default().with_title("Latchbook");

    #[cfg(not(target_os = "android"))]
    let viewport = egui::ViewportBuilder::default()
        .with_title("Latchbook")
        .with_inner_size([1080.0, 720.0])
        .with_min_inner_size([760.0, 520.0]);

    eframe::NativeOptions {
        viewport,
        ..Default::default()
    }
}

fn run_with_data_root(
    options: eframe::NativeOptions,
    data_root: Option<PathBuf>,
    ime_controller: ime::ImeController,
) -> eframe::Result {
    eframe::run_native(
        "Latchbook",
        options,
        Box::new(move |cc| {
            Ok(Box::new(gui::LatchbookApp::new(
                cc,
                data_root,
                ime_controller,
            )))
        }),
    )
}

pub fn run_desktop() -> eframe::Result {
    disable_core_dumps();
    signals::install_shutdown_handlers();

    #[cfg(target_os = "android")]
    let data_root = None;

    #[cfg(not(target_os = "android"))]
    let data_root = std::env::current_exe()
        .ok()
        .and_then(|executable| executable.parent().map(PathBuf::from));

    run_with_data_root(native_options(), data_root, ime::ImeController::disabled())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    disable_core_dumps();
    let data_root = app.internal_data_path();
    let ime_controller = ime::ImeController::new(app.clone());
    let mut options = native_options();
    options.android_app = Some(app);
    let _ = run_with_data_root(options, data_root, ime_controller);
}

fn disable_core_dumps() {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid rlimit structure for this process.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
            #[cfg(target_os = "linux")]
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}
