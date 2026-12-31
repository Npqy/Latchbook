#[cfg(target_os = "android")]
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    time::{Duration, Instant},
};

#[cfg(target_os = "android")]
use jni::{
    jni_sig, jni_str,
    objects::{JObject, JString, JValue},
    refs::Global,
    Env, JavaVM,
};
#[cfg(target_os = "android")]
use std::cell::RefCell;
#[cfg(target_os = "android")]
use winit::platform::android::activity::AndroidApp;

#[cfg(target_os = "android")]
const POLL_INTERVAL: Duration = Duration::from_millis(33);
#[cfg(target_os = "android")]
const SYNC_TIMEOUT: Duration = Duration::from_millis(500);

// android.text.InputType
#[cfg(target_os = "android")]
const TYPE_CLASS_TEXT: i32 = 0x1;
#[cfg(target_os = "android")]
const TYPE_TEXT_VARIATION_PASSWORD: i32 = 0x80;
#[cfg(target_os = "android")]
const TYPE_TEXT_FLAG_MULTI_LINE: i32 = 0x0002_0000;

// android.view.inputmethod.EditorInfo
#[cfg(target_os = "android")]
const IME_ACTION_GO: i32 = 2;
#[cfg(target_os = "android")]
const IME_FLAG_NO_PERSONALIZED_LEARNING: i32 = 0x0100_0000;
#[cfg(target_os = "android")]
const IME_FLAG_NO_FULLSCREEN: i32 = 0x0200_0000;
#[cfg(target_os = "android")]
const IME_FLAG_NO_EXTRACT_UI: i32 = 0x1000_0000;

// android.view.View
#[cfg(target_os = "android")]
const IMPORTANT_FOR_AUTOFILL_NO: i32 = 2;

#[cfg(target_os = "android")]
const PASSWORD_INPUT_TYPE: i32 = TYPE_CLASS_TEXT | TYPE_TEXT_VARIATION_PASSWORD;
#[cfg(target_os = "android")]
const PASSWORD_IME_OPTIONS: i32 = IME_ACTION_GO
    | IME_FLAG_NO_PERSONALIZED_LEARNING
    | IME_FLAG_NO_FULLSCREEN
    | IME_FLAG_NO_EXTRACT_UI;
#[cfg(target_os = "android")]
const TEXT_INPUT_TYPE: i32 = TYPE_CLASS_TEXT | TYPE_TEXT_FLAG_MULTI_LINE;
#[cfg(target_os = "android")]
const TEXT_IME_OPTIONS: i32 = IME_FLAG_NO_FULLSCREEN | IME_FLAG_NO_EXTRACT_UI;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub enum PasswordField {
    Primary,
    Confirmation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub enum InputTarget {
    Password(PasswordField),
    Content,
}

#[cfg(target_os = "android")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorMode {
    Password,
    Text,
}

#[cfg(target_os = "android")]
struct Editor {
    activity: usize,
    view: Global<JObject<'static>>,
    version: u64,
    mode: Option<EditorMode>,
}

#[cfg(target_os = "android")]
thread_local! {
    static EDITOR: RefCell<Option<Editor>> = RefCell::default();
}

#[cfg(target_os = "android")]
struct Snapshot {
    version: u64,
    text: String,
}

#[cfg(target_os = "android")]
pub struct ImeController {
    app: Option<AndroidApp>,
    sender: Sender<Snapshot>,
    receiver: Receiver<Snapshot>,
    poll_in_flight: Arc<AtomicBool>,
    active_input: Option<InputTarget>,
    version: u64,
    last_poll: Option<Instant>,
}

#[cfg(target_os = "android")]
impl ImeController {
    pub fn new(app: AndroidApp) -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            app: Some(app),
            sender,
            receiver,
            poll_in_flight: Arc::new(AtomicBool::new(false)),
            active_input: None,
            version: 0,
            last_poll: None,
        }
    }

    pub fn disabled() -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            app: None,
            sender,
            receiver,
            poll_in_flight: Arc::new(AtomicBool::new(false)),
            active_input: None,
            version: 0,
            last_poll: None,
        }
    }

    pub fn focus_password(&mut self, field: PasswordField, current_text: &str) {
        self.focus_input(
            InputTarget::Password(field),
            current_text,
            EditorMode::Password,
        );
    }

    pub fn focus_content(&mut self, current_text: &str) {
        self.focus_input(InputTarget::Content, current_text, EditorMode::Text);
    }

    fn focus_input(&mut self, target: InputTarget, current_text: &str, mode: EditorMode) {
        let switched = self.active_input != Some(target);
        if switched {
            self.active_input = Some(target);
            self.version = self.version.wrapping_add(1);
            self.last_poll = None;
        }
        let version = self.version;
        let text = current_text.to_owned();
        self.on_ui(move |env, editor, activity| {
            if editor.mode != Some(mode) {
                configure_editor(env, editor.view.as_ref(), mode)?;
                editor.mode = Some(mode);
            }
            if switched || editor.version != version {
                write_editor(env, &editor.view, &text)?;
                editor.version = version;
            }
            show_keyboard(env, &editor.view, activity)
        });
    }

    pub fn replace_active_text(&mut self, current_text: &str) {
        let Some(active_input) = self.active_input else {
            return;
        };
        let mode = match active_input {
            InputTarget::Password(_) => EditorMode::Password,
            InputTarget::Content => EditorMode::Text,
        };
        self.version = self.version.wrapping_add(1);
        self.last_poll = None;
        let version = self.version;
        let text = current_text.to_owned();
        self.on_ui(move |env, editor, activity| {
            if editor.mode != Some(mode) {
                configure_editor(env, editor.view.as_ref(), mode)?;
                editor.mode = Some(mode);
            }
            write_editor(env, &editor.view, &text)?;
            editor.version = version;
            show_keyboard(env, &editor.view, activity)
        });
    }

    pub fn flush_input(&mut self) -> Option<(InputTarget, String)> {
        let active_input = self.active_input?;
        let (sender, receiver) = mpsc::channel();
        self.on_ui(
            move |env, editor, _activity| match read_editor(env, &editor.view) {
                Ok(text) => {
                    let _ = sender.send(Some((editor.version, text)));
                    Ok(())
                }
                Err(error) => {
                    let _ = sender.send(None);
                    Err(error)
                }
            },
        );
        let Some(Some((editor_version, text))) = receiver.recv_timeout(SYNC_TIMEOUT).ok() else {
            return None;
        };
        if editor_version != self.version {
            return None;
        }
        self.version = self.version.wrapping_add(1);
        self.last_poll = None;
        let version = self.version;
        self.on_ui(move |_env, editor, _activity| {
            editor.version = version;
            Ok(())
        });
        Some((active_input, text))
    }

    pub fn clear_focus(&mut self) {
        if self.active_input.take().is_none() {
            return;
        }
        self.version = self.version.wrapping_add(1);
        self.last_poll = None;
        let version = self.version;
        self.on_ui(move |env, editor, activity| {
            hide_keyboard(env, &editor.view, activity)?;
            write_editor(env, &editor.view, "")?;
            editor.version = version;
            Ok(())
        });
    }

    pub fn poll_input(&mut self) -> Option<(InputTarget, String)> {
        let active_input = self.active_input?;
        let mut newest = None;
        for snapshot in self.receiver.try_iter() {
            if snapshot.version == self.version {
                newest = Some(snapshot.text);
            }
        }

        let now = Instant::now();
        let due = self
            .last_poll
            .is_none_or(|last| now.saturating_duration_since(last) >= POLL_INTERVAL);
        if due && !self.poll_in_flight.swap(true, Ordering::AcqRel) {
            self.last_poll = Some(now);
            self.request_snapshot();
        }

        newest.map(|text| (active_input, text))
    }

    pub fn needs_poll(&self) -> bool {
        self.active_input.is_some()
    }

    fn request_snapshot(&self) {
        let sender = self.sender.clone();
        let in_flight = self.poll_in_flight.clone();
        self.on_ui(move |env, editor, _activity| {
            let text = read_editor(env, &editor.view);
            in_flight.store(false, Ordering::Release);
            let text = text?;
            let _ = sender.send(Snapshot {
                version: editor.version,
                text,
            });
            Ok(())
        });
    }

    fn on_ui(
        &self,
        work: impl FnOnce(&mut Env<'_>, &mut Editor, &JObject<'_>) -> jni::errors::Result<()>
            + Send
            + 'static,
    ) {
        let Some(app) = self.app.clone() else {
            return;
        };
        let callback_app = app.clone();
        app.run_on_java_main_thread(Box::new(move || {
            // SAFETY: android-activity owns a valid JVM for the lifetime of the app.
            let vm = unsafe { JavaVM::from_raw(callback_app.vm_as_ptr().cast()) };
            let result = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
                let raw: jni::sys::jobject = callback_app.activity_as_ptr().cast();
                // SAFETY: this is a global reference owned by `app` for this closure.
                let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
                let activity: &JObject<'_> = activity.as_ref();
                EDITOR.with_borrow_mut(|slot| {
                    if slot
                        .as_ref()
                        .is_none_or(|editor| editor.activity != raw as usize)
                    {
                        *slot = Some(Editor {
                            activity: raw as usize,
                            view: create_editor(env, activity)?,
                            version: 0,
                            mode: None,
                        });
                    }
                    match slot.as_mut() {
                        Some(editor) => work(env, editor, activity),
                        None => Ok(()),
                    }
                })
            });
            if let Err(error) = result {
                eprintln!("Android keyboard bridge failed: {error:?}");
            }
        }));
    }
}

#[cfg(not(target_os = "android"))]
pub struct ImeController;

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
impl ImeController {
    pub fn disabled() -> Self {
        Self
    }

    pub fn focus_password(&mut self, _field: PasswordField, _current_text: &str) {}

    pub fn focus_content(&mut self, _current_text: &str) {}

    pub fn replace_active_text(&mut self, _current_text: &str) {}

    pub fn flush_input(&mut self) -> Option<(InputTarget, String)> {
        None
    }

    pub fn clear_focus(&mut self) {}

    pub fn poll_input(&mut self) -> Option<(InputTarget, String)> {
        None
    }

    pub fn needs_poll(&self) -> bool {
        false
    }
}

#[cfg(target_os = "android")]
fn create_editor(
    env: &mut Env<'_>,
    activity: &JObject<'_>,
) -> jni::errors::Result<Global<JObject<'static>>> {
    let view = env.new_object(
        jni_str!("android/widget/EditText"),
        jni_sig!("(Landroid/content/Context;)V"),
        &[JValue::Object(activity)],
    )?;
    env.call_method(&view, jni_str!("setSingleLine"), jni_sig!("()V"), &[])?;
    if let Err(error) = env.call_method(
        &view,
        jni_str!("setImportantForAutofill"),
        jni_sig!("(I)V"),
        &[JValue::Int(IMPORTANT_FOR_AUTOFILL_NO)],
    ) {
        eprintln!("Android autofill hint unavailable: {error:?}");
    }
    let params = env.new_object(
        jni_str!("android/view/ViewGroup$LayoutParams"),
        jni_sig!("(II)V"),
        &[JValue::Int(1), JValue::Int(1)],
    )?;
    env.call_method(
        activity,
        jni_str!("addContentView"),
        jni_sig!("(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V"),
        &[JValue::Object(&view), JValue::Object(&params)],
    )?;
    env.new_global_ref(view)
}

#[cfg(target_os = "android")]
fn configure_editor(
    env: &mut Env<'_>,
    view: &JObject<'_>,
    mode: EditorMode,
) -> jni::errors::Result<()> {
    let (single_line, input_type, ime_options) = match mode {
        EditorMode::Password => (true, PASSWORD_INPUT_TYPE, PASSWORD_IME_OPTIONS),
        EditorMode::Text => (false, TEXT_INPUT_TYPE, TEXT_IME_OPTIONS),
    };
    env.call_method(
        view,
        jni_str!("setSingleLine"),
        jni_sig!("(Z)V"),
        &[JValue::Bool(single_line)],
    )?;
    // Reapplying the input type restarts the IME connection with the selected mode.
    env.call_method(
        view,
        jni_str!("setInputType"),
        jni_sig!("(I)V"),
        &[JValue::Int(input_type)],
    )?;
    env.call_method(
        view,
        jni_str!("setImeOptions"),
        jni_sig!("(I)V"),
        &[JValue::Int(ime_options)],
    )?;
    Ok(())
}

#[cfg(target_os = "android")]
fn show_keyboard(
    env: &mut Env<'_>,
    view: &Global<JObject<'static>>,
    activity: &JObject<'_>,
) -> jni::errors::Result<()> {
    let name = JString::new(env, "input_method")?;
    let manager = env
        .call_method(
            activity,
            jni_str!("getSystemService"),
            jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
            &[JValue::Object(&name)],
        )?
        .l()?;
    let view_object: &JObject<'_> = view.as_ref();
    let focused = env
        .call_method(view_object, jni_str!("requestFocus"), jni_sig!("()Z"), &[])?
        .z()?;
    let shown = env
        .call_method(
            &manager,
            jni_str!("showSoftInput"),
            jni_sig!("(Landroid/view/View;I)Z"),
            &[JValue::Object(view_object), JValue::Int(0)],
        )?
        .z()?;
    if !focused || !shown {
        eprintln!("Android secure keyboard not shown: focused={focused}, shown={shown}");
    }
    Ok(())
}

#[cfg(target_os = "android")]
fn hide_keyboard(
    env: &mut Env<'_>,
    view: &Global<JObject<'static>>,
    activity: &JObject<'_>,
) -> jni::errors::Result<()> {
    let name = JString::new(env, "input_method")?;
    let manager = env
        .call_method(
            activity,
            jni_str!("getSystemService"),
            jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
            &[JValue::Object(&name)],
        )?
        .l()?;
    let view_object: &JObject<'_> = view.as_ref();
    let token = env
        .call_method(
            view_object,
            jni_str!("getWindowToken"),
            jni_sig!("()Landroid/os/IBinder;"),
            &[],
        )?
        .l()?;
    env.call_method(
        &manager,
        jni_str!("hideSoftInputFromWindow"),
        jni_sig!("(Landroid/os/IBinder;I)Z"),
        &[JValue::Object(&token), JValue::Int(0)],
    )?;
    Ok(())
}

#[cfg(target_os = "android")]
fn read_editor(env: &mut Env<'_>, view: &Global<JObject<'static>>) -> jni::errors::Result<String> {
    editor_text(env, view.as_ref())
}

#[cfg(target_os = "android")]
fn editor_text(env: &mut Env<'_>, view: &JObject<'_>) -> jni::errors::Result<String> {
    let text = env
        .call_method(
            view,
            jni_str!("getText"),
            jni_sig!("()Landroid/text/Editable;"),
            &[],
        )?
        .l()?;
    let text = env
        .call_method(
            &text,
            jni_str!("toString"),
            jni_sig!("()Ljava/lang/String;"),
            &[],
        )?
        .l()?;
    env.cast_local::<JString>(text)?.try_to_string(env)
}

#[cfg(target_os = "android")]
fn write_editor(
    env: &mut Env<'_>,
    view: &Global<JObject<'static>>,
    text_value: &str,
) -> jni::errors::Result<()> {
    let view: &JObject<'_> = view.as_ref();
    if editor_text(env, view)? != text_value {
        let text = JString::new(env, text_value)?;
        env.call_method(
            view,
            jni_str!("setText"),
            jni_sig!("(Ljava/lang/CharSequence;)V"),
            &[JValue::Object(&text)],
        )?;
    }
    let end = text_value.encode_utf16().count() as i32;
    env.call_method(
        view,
        jni_str!("setSelection"),
        jni_sig!("(II)V"),
        &[JValue::Int(end), JValue::Int(end)],
    )?;
    Ok(())
}
