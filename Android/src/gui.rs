#[cfg(target_os = "android")]
use crate::ime::InputTarget;
use crate::{
    crypto::{self, SessionKey},
    ime::{ImeController, PasswordField},
    signals,
    vault::{self, FileVersion, PathKind},
};
use blake2::{Blake2s256, Digest};
use eframe::{
    egui::{self, RichText, TextBuffer},
    CreationContext,
};
#[cfg(any(not(target_os = "android"), test))]
use std::fs;
use std::{
    ops::{Deref, DerefMut},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const MIN_MASTER_PASSWORD_CHARS: usize = vault::MIN_MASTER_PASSWORD_CHARS;
const MAX_MASTER_PASSWORD_BYTES: usize = vault::MAX_MASTER_PASSWORD_BYTES;
const MAX_EDITOR_CONTENT_BYTES: usize =
    vault::MAX_PASSWORD_BOOK_BYTES as usize - crypto::CIPHERTEXT_OVERHEAD;
const MAX_SEARCH_BYTES: usize = 4096;
const CONTENT_UNDO_DEPTH: usize = 4;
const MAX_CONTENT_UNDO_BYTES: usize = MAX_EDITOR_CONTENT_BYTES;
#[cfg(target_os = "android")]
const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(3 * 60);
#[cfg(not(target_os = "android"))]
const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
#[cfg(not(target_os = "android"))]
const FOCUS_LOCK_TIMEOUT: Duration = Duration::from_secs(60);
const JOB_TIMEOUT: Duration = Duration::from_secs(15);
const SEARCH_DEBOUNCE: Duration = Duration::from_millis(180);
const PASSWORD_FIELD_ID: &str = "latchbook_master_password_field";
const CONFIRMATION_FIELD_ID: &str = "latchbook_master_password_confirmation";
const CONTENT_EDITOR_ID: &str = "latchbook_password_book_editor";
const SEARCH_FIELD_ID: &str = "latchbook_search_field";
const ACCENT: egui::Color32 = egui::Color32::from_rgb(52, 199, 170);
const ACCENT_DARK: egui::Color32 = egui::Color32::from_rgb(29, 130, 112);
const BACKGROUND: egui::Color32 = egui::Color32::from_rgb(14, 17, 23);
const CARD: egui::Color32 = egui::Color32::from_rgb(24, 29, 38);
const EDITOR: egui::Color32 = egui::Color32::from_rgb(18, 22, 30);
const BORDER: egui::Color32 = egui::Color32::from_rgb(48, 57, 72);
const MUTED: egui::Color32 = egui::Color32::from_rgb(154, 164, 181);
const ERROR: egui::Color32 = egui::Color32::from_rgb(255, 113, 118);
const SUCCESS: egui::Color32 = egui::Color32::from_rgb(100, 220, 160);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Locked,
    Editor,
}

#[cfg(target_os = "android")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecurePasswordAction {
    None,
    Focus,
    Delete,
}

#[derive(Clone, Copy)]
enum StatusKind {
    Info,
    Success,
    Error,
}

struct StatusMessage {
    text: String,
    kind: StatusKind,
}

struct LockedText {
    value: Zeroizing<String>,
    locked_address: Option<(usize, usize)>,
}

impl LockedText {
    fn new(value: String) -> Self {
        Self::from_zeroizing(Zeroizing::new(value))
    }

    fn from_zeroizing(value: Zeroizing<String>) -> Self {
        let mut text = Self {
            value,
            locked_address: None,
        };
        text.ensure_locked();
        text
    }

    fn with_capacity(capacity: usize) -> Self {
        Self::new(String::with_capacity(capacity))
    }

    fn ensure_locked(&mut self) {
        if self.value.capacity() == 0 {
            return;
        }
        let current = (self.value.as_ptr() as usize, self.value.capacity());
        if self.locked_address == Some(current) {
            return;
        }
        #[cfg(unix)]
        {
            // SAFETY: the String allocation is live for the checked capacity.
            let result = unsafe {
                libc::mlock(
                    self.value.as_ptr().cast::<libc::c_void>(),
                    self.value.capacity(),
                )
            };
            self.locked_address = (result == 0).then_some(current);
        }
    }

    fn wipe(&mut self) {
        self.value.zeroize();
        #[cfg(unix)]
        if let Some((address, length)) = self.locked_address {
            if address == self.value.as_ptr() as usize {
                // SAFETY: the tracked allocation is still the current one.
                unsafe {
                    libc::munlock(address as *const libc::c_void, length);
                }
            }
        }
        self.locked_address = None;
        self.value.clear();
    }
}

struct LockedBytes {
    value: Zeroizing<Vec<u8>>,
    memory_locked: bool,
}

impl LockedBytes {
    fn new(value: Vec<u8>) -> Self {
        let mut bytes = Self {
            value: Zeroizing::new(value),
            memory_locked: false,
        };
        if bytes.value.capacity() > 0 {
            #[cfg(unix)]
            {
                // SAFETY: the vector allocation remains live for the checked capacity.
                bytes.memory_locked = unsafe {
                    libc::mlock(
                        bytes.value.as_ptr().cast::<libc::c_void>(),
                        bytes.value.capacity(),
                    ) == 0
                };
            }
        }
        bytes
    }
}

impl AsRef<[u8]> for LockedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.value
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.value.zeroize();
        #[cfg(unix)]
        if self.memory_locked {
            // SAFETY: the same allocation is still live while it is unlocked.
            unsafe {
                libc::munlock(
                    self.value.as_ptr().cast::<libc::c_void>(),
                    self.value.capacity(),
                );
            }
        }
    }
}

struct ByteLimitedText<'a> {
    text: &'a mut LockedText,
    maximum_bytes: usize,
    truncated: bool,
    undo_history: Option<&'a mut Vec<LockedText>>,
    mutation_recorded: bool,
}

impl<'a> ByteLimitedText<'a> {
    fn locked(text: &'a mut LockedText, maximum_bytes: usize) -> Self {
        Self {
            text,
            maximum_bytes,
            truncated: false,
            undo_history: None,
            mutation_recorded: false,
        }
    }

    fn with_undo_history(
        text: &'a mut LockedText,
        maximum_bytes: usize,
        undo_history: &'a mut Vec<LockedText>,
    ) -> Self {
        Self {
            text,
            maximum_bytes,
            truncated: false,
            undo_history: Some(undo_history),
            mutation_recorded: false,
        }
    }

    fn string_mut(&mut self) -> &mut String {
        self.text
    }

    fn record_undo_before_mutation(&mut self) {
        if self.mutation_recorded {
            return;
        }
        let Some(history) = self.undo_history.as_deref_mut() else {
            return;
        };
        push_bounded_history(history, LockedText::new(self.text.to_string()));
        self.mutation_recorded = true;
    }
}

impl TextBuffer for ByteLimitedText<'_> {
    fn type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<ByteLimitedText<'static>>()
    }

    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.text
    }

    fn insert_text(&mut self, text: &str, char_index: egui::text::CharIndex) -> usize {
        let current = self.as_str();
        let byte_index = current
            .char_indices()
            .nth(char_index.0)
            .map(|(index, _)| index)
            .unwrap_or(current.len());
        let remaining = self.maximum_bytes.saturating_sub(current.len());
        let insert_bytes = floor_utf8_boundary(text, remaining);
        let inserted = &text[..insert_bytes];
        if inserted.len() != text.len() {
            self.truncated = true;
        }
        if inserted.is_empty() {
            return 0;
        }
        self.record_undo_before_mutation();
        let inserted_chars = inserted.chars().count();
        self.string_mut().insert_str(byte_index, inserted);
        inserted_chars
    }

    fn delete_char_range(&mut self, char_range: std::ops::Range<egui::text::CharIndex>) {
        let current = self.as_str();
        let byte_start = current
            .char_indices()
            .nth(char_range.start.0)
            .map(|(index, _)| index)
            .unwrap_or(current.len());
        let byte_end = current
            .char_indices()
            .nth(char_range.end.0)
            .map(|(index, _)| index)
            .unwrap_or(current.len());
        if byte_start >= byte_end {
            return;
        }
        self.record_undo_before_mutation();
        let string = self.string_mut();
        let mut tail = string.split_off(byte_end);
        let mut removed = string.split_off(byte_start);
        removed.zeroize();
        string.push_str(&tail);
        tail.zeroize();
    }
}

impl Deref for LockedText {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for LockedText {
    fn deref_mut(&mut self) -> &mut Self::Target {
        #[cfg(unix)]
        if let Some((address, length)) = self.locked_address.take() {
            if address == self.value.as_ptr() as usize {
                // SAFETY: the tracked allocation is still current.
                unsafe {
                    libc::munlock(address as *const libc::c_void, length);
                }
            }
        }
        self.locked_address = None;
        &mut self.value
    }
}

impl Drop for LockedText {
    fn drop(&mut self) {
        self.value.zeroize();
        #[cfg(unix)]
        if let Some((address, length)) = self.locked_address {
            if address == self.value.as_ptr() as usize {
                // SAFETY: the tracked locked allocation is still current.
                unsafe {
                    libc::munlock(address as *const libc::c_void, length);
                }
            }
        }
    }
}

impl StatusMessage {
    fn info(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: StatusKind::Info,
        }
    }

    fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: StatusKind::Success,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: StatusKind::Error,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingAction {
    Lock,
    AutoLock,
}

enum JobMessage {
    Unlocked {
        content: Zeroizing<String>,
        session_key: SessionKey,
        file_version: FileVersion,
        path: PathBuf,
        rollback_warning: Option<String>,
    },
    Created {
        session_key: SessionKey,
        file_version: FileVersion,
        path: PathBuf,
        storage_warning: Option<String>,
        marker_warning: Option<String>,
    },
    Saved {
        file_version: FileVersion,
        path: PathBuf,
        revision: u64,
        storage_warning: Option<String>,
        marker_warning: Option<String>,
        content: LockedText,
    },
    Cancelled {
        content: Option<LockedText>,
    },
    Failed {
        error: String,
        content: Option<LockedText>,
    },
    VersionAcknowledged {
        path: PathBuf,
        file_version: FileVersion,
        result: Result<vault::VersionRecordUpdate, String>,
    },
}

struct BackgroundJob {
    receiver: Receiver<JobMessage>,
    label: &'static str,
    after_save: Option<PendingAction>,
    kind: JobKind,
    started_at: Instant,
    cancel: Arc<AtomicBool>,
    timed_out: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchCharRange {
    start: usize,
    end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchTarget {
    range: SearchCharRange,
    ordinal: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchDirection {
    Forward,
    Backward,
}

#[derive(Clone, Copy)]
struct SearchJumpRequest {
    cursor_char: usize,
    direction: SearchDirection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchOutcome {
    count: usize,
    target: Option<SearchTarget>,
}

struct SearchResult {
    revision: u64,
    fingerprint: [u8; 32],
    outcome: Option<SearchOutcome>,
}

struct SearchJob {
    receiver: Receiver<SearchResult>,
    revision: u64,
    fingerprint: [u8; 32],
    cancel: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for SearchJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BackgroundJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Unlock,
    Create,
    Save,
    AcknowledgeVersion,
}

pub struct LatchbookApp {
    ui_ctx: egui::Context,
    screen: Screen,
    path: Option<PathBuf>,
    password_input: LockedText,
    confirmation_input: LockedText,
    session_key: Option<Arc<SessionKey>>,
    file_version: Option<FileVersion>,
    content: LockedText,
    content_undo: Vec<LockedText>,
    content_redo: Vec<LockedText>,
    recovery_content: Option<LockedText>,
    recovery_path: Option<PathBuf>,
    recovery_base_version: Option<FileVersion>,
    recovery_conflict: bool,
    recovery_discard_confirm: bool,
    dirty: bool,
    content_revision: u64,
    search: LockedText,
    search_cache: Option<(u64, [u8; 32], usize)>,
    search_snapshot: Option<(u64, Arc<LockedBytes>)>,
    search_job: Option<SearchJob>,
    search_jump_job: Option<SearchJob>,
    pending_search_target: Option<SearchTarget>,
    search_debounce_since: Option<Instant>,
    show_passwords: bool,
    status: Option<StatusMessage>,
    busy: Option<BackgroundJob>,
    pending_action: Option<PendingAction>,
    last_activity_boot: Duration,
    #[cfg_attr(target_os = "android", allow(dead_code))]
    focus_lost_since_boot: Option<Duration>,
    allow_close: bool,
    close_after_save: bool,
    close_failure_dialog: bool,
    rollback_warning: Option<String>,
    signal_shutdown: bool,
    failed_action: Option<PendingAction>,
    unlock_failures: u32,
    unlock_blocked_until: Option<Instant>,
    ime_controller: ImeController,
    active_password_field: Option<PasswordField>,
}

impl LatchbookApp {
    pub fn new(
        cc: &CreationContext<'_>,
        data_root: Option<PathBuf>,
        ime_controller: ImeController,
    ) -> Self {
        configure_egui(&cc.egui_ctx);
        reset_text_edit_state(&cc.egui_ctx, PASSWORD_FIELD_ID, 0);
        reset_text_edit_state(&cc.egui_ctx, CONFIRMATION_FIELD_ID, 0);
        reset_text_edit_state(&cc.egui_ctx, CONTENT_EDITOR_ID, 0);
        reset_text_edit_state(&cc.egui_ctx, SEARCH_FIELD_ID, 0);

        let (path, status) = match vault::default_book_path(data_root.as_deref()) {
            Ok(path) => (Some(path), None),
            Err(error) => (
                None,
                Some(StatusMessage::error(format!(
                    "无法确定固定密码本位置: {error}"
                ))),
            ),
        };

        Self {
            ui_ctx: cc.egui_ctx.clone(),
            screen: Screen::Locked,
            path,
            password_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            confirmation_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            session_key: None,
            file_version: None,
            content: LockedText::new(String::new()),
            content_undo: Vec::new(),
            content_redo: Vec::new(),
            recovery_content: None,
            recovery_path: None,
            recovery_base_version: None,
            recovery_conflict: false,
            recovery_discard_confirm: false,
            dirty: false,
            content_revision: 0,
            search: LockedText::with_capacity(MAX_SEARCH_BYTES),
            search_cache: None,
            search_snapshot: None,
            search_job: None,
            search_jump_job: None,
            pending_search_target: None,
            search_debounce_since: None,
            show_passwords: false,
            status,
            busy: None,
            pending_action: None,
            last_activity_boot: boot_time(),
            focus_lost_since_boot: None,
            allow_close: false,
            close_after_save: false,
            close_failure_dialog: false,
            rollback_warning: None,
            signal_shutdown: false,
            failed_action: None,
            unlock_failures: 0,
            unlock_blocked_until: None,
            ime_controller,
            active_password_field: None,
        }
    }

    fn poll_job(&mut self, ctx: &egui::Context) {
        let received = self.busy.as_ref().map(|job| job.receiver.try_recv());
        match received {
            Some(Ok(message)) => {
                let after_save = self.busy.as_ref().and_then(|job| job.after_save);
                let kind = self.busy.as_ref().map(|job| job.kind);
                self.busy = None;
                self.handle_job_message(message, after_save, kind);
            }
            Some(Err(TryRecvError::Empty)) => {
                let mut cancelled_after_timeout = false;
                if let Some(job) = &self.busy {
                    if job.started_at.elapsed() >= JOB_TIMEOUT && !job.timed_out {
                        job.cancel.store(true, Ordering::Release);
                        cancelled_after_timeout = true;
                    }
                }
                if cancelled_after_timeout {
                    if let Some(job) = &mut self.busy {
                        job.timed_out = true;
                    }
                    self.status = Some(StatusMessage::info(
                        "后台操作超时，已请求取消；当前文件操作返回后会解除阻塞",
                    ));
                    ctx.request_repaint_after(Duration::from_millis(40));
                    return;
                }
                ctx.request_repaint_after(Duration::from_millis(40));
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.busy = None;
                self.status = Some(StatusMessage::error("后台任务意外中止，请重试"));
            }
            None => {}
        }
    }

    fn handle_job_message(
        &mut self,
        message: JobMessage,
        after_save: Option<PendingAction>,
        kind: Option<JobKind>,
    ) {
        match message {
            JobMessage::Unlocked {
                content,
                session_key,
                file_version,
                path,
                rollback_warning,
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error(
                        "解锁结果对应的密码本路径已变化，已丢弃",
                    ));
                    return;
                }
                let recovered = self.recovery_content.take();
                let using_recovery = recovered.is_some();
                let recovery_matches_current = recovered.is_some()
                    && self.recovery_path.as_ref() == Some(&path)
                    && self.recovery_base_version.as_ref() == Some(&file_version);
                self.recovery_discard_confirm = false;
                self.clear_content_history();
                self.content = recovered.unwrap_or_else(|| LockedText::from_zeroizing(content));
                if using_recovery && recovery_matches_current {
                    self.recovery_path = None;
                    self.recovery_base_version = None;
                    self.recovery_conflict = false;
                } else if using_recovery {
                    self.recovery_conflict = true;
                } else {
                    self.recovery_path = None;
                    self.recovery_base_version = None;
                    self.recovery_conflict = false;
                }
                reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
                let memory_locked = session_key.memory_locked();
                self.session_key = Some(Arc::new(session_key));
                self.file_version = Some(file_version);
                self.dirty = using_recovery;
                self.content_revision = u64::from(using_recovery);
                self.screen = Screen::Editor;
                self.rollback_warning = if self.recovery_conflict {
                    merge_warnings(
                        rollback_warning,
                        Some(
                            "自动恢复的草稿基于密码本旧版本，当前磁盘版本未被覆盖；请先明确处理版本冲突"
                                .to_owned(),
                        ),
                    )
                } else {
                    rollback_warning
                };
                self.last_activity_boot = boot_time();
                self.unlock_failures = 0;
                self.unlock_blocked_until = None;
                self.clear_password_fields();
                self.status = if self.recovery_conflict {
                    Some(StatusMessage::error(
                        "已恢复自动锁定前未能保存的修改，但它基于旧版本；请先明确处理版本冲突",
                    ))
                } else if self.rollback_warning.is_some() {
                    Some(StatusMessage::error(
                        "密码本已解锁，但检测到版本异常，请确认当前版本",
                    ))
                } else if using_recovery {
                    Some(StatusMessage::error(
                        "已恢复自动锁定前未能保存的修改，请检查内容并重新保存",
                    ))
                } else if memory_locked {
                    Some(StatusMessage::success(
                        "密码验证成功，密码本已解密，核心敏感内存已锁定",
                    ))
                } else {
                    None
                };
            }
            JobMessage::Created {
                session_key,
                file_version,
                path,
                storage_warning,
                marker_warning,
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error(
                        "创建结果对应的密码本路径已变化，已丢弃",
                    ));
                    return;
                }
                self.clear_content_history();
                self.content = LockedText::new(String::new());
                self.recovery_path = None;
                self.recovery_base_version = None;
                self.recovery_conflict = false;
                self.recovery_discard_confirm = false;
                reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
                let memory_locked = session_key.memory_locked();
                self.session_key = Some(Arc::new(session_key));
                self.file_version = Some(file_version);
                self.dirty = false;
                self.content_revision = 0;
                self.screen = Screen::Editor;
                self.rollback_warning = None;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                self.status = Some(
                    if let Some(warning) = merge_warnings(storage_warning, marker_warning) {
                        StatusMessage::error(format!("密码本已创建，但需要确认: {warning}"))
                    } else if memory_locked {
                        StatusMessage::success("密码本已创建，核心敏感内存已锁定")
                    } else {
                        StatusMessage::info(
                            "密码本已创建，但系统不允许锁定核心敏感内存，防护已降级",
                        )
                    },
                );
            }
            JobMessage::Saved {
                file_version,
                path,
                revision,
                storage_warning,
                marker_warning,
                content,
            } => {
                self.content = content;
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error("保存结果对应的路径已变化，已忽略"));
                    return;
                }
                self.file_version = Some(file_version);
                let current_revision_saved = self.content_revision == revision;
                if current_revision_saved {
                    self.dirty = false;
                    self.status = Some(
                        if let Some(warning) = merge_warnings(storage_warning, marker_warning) {
                            StatusMessage::error(format!("修改已写入，但需要确认: {warning}"))
                        } else {
                            StatusMessage::success("修改已加密保存")
                        },
                    );
                } else {
                    self.status = Some(StatusMessage::error(
                        "保存期间内容发生变化，当前修改仍未保存",
                    ));
                }
                if !current_revision_saved {
                    self.close_after_save = false;
                    return;
                }
                if self.close_after_save
                    && !self.signal_shutdown
                    && self
                        .status
                        .as_ref()
                        .is_some_and(|status| matches!(status.kind, StatusKind::Error))
                {
                    self.close_after_save = false;
                    self.close_failure_dialog = true;
                    return;
                }
                if self.close_after_save {
                    self.close_after_save = false;
                    self.allow_close = true;
                } else if let Some(action) = after_save {
                    self.perform_action_after_save(action);
                }
            }
            JobMessage::Cancelled { content } => {
                if let Some(content) = content {
                    self.content = content;
                }
                let closing = self.signal_shutdown || self.close_after_save;
                self.signal_shutdown = false;
                self.close_after_save = false;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                if closing {
                    self.close_failure_dialog = true;
                    self.status = Some(StatusMessage::error(
                        "后台操作已取消，窗口因存在未保存修改而保持打开",
                    ));
                } else if let Some(action) = after_save {
                    if action == PendingAction::AutoLock {
                        self.lock_preserving_recovery(
                            "后台保存已取消，已安全自动锁定；未保存修改已保留，重新解锁后可恢复",
                        );
                    } else {
                        self.lock_preserving_recovery(
                            "后台保存已取消，密码本已锁定；未保存修改已保留，重新解锁后可恢复",
                        );
                    }
                } else if kind == Some(JobKind::Save) {
                    self.status = Some(StatusMessage::error(
                        "保存已安全终止，当前修改仍未保存，请重试",
                    ));
                } else {
                    self.status = Some(StatusMessage::info("后台操作已安全终止，请重试"));
                }
            }
            JobMessage::Failed { error, content } => {
                if let Some(content) = content {
                    self.content = content;
                }
                let was_closing = self.close_after_save;
                self.close_after_save = false;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                self.status = Some(StatusMessage::error(&error));
                if kind == Some(JobKind::Unlock) {
                    self.unlock_failures = self.unlock_failures.saturating_add(1);
                    let delay = 1_u64
                        .checked_shl(self.unlock_failures.min(5))
                        .unwrap_or(30)
                        .min(30);
                    self.unlock_blocked_until = Some(Instant::now() + Duration::from_secs(delay));
                }
                if self.signal_shutdown {
                    self.signal_shutdown = false;
                    self.close_after_save = false;
                    self.close_failure_dialog = true;
                } else if was_closing {
                    self.close_failure_dialog = true;
                } else if after_save == Some(PendingAction::AutoLock) {
                    self.lock_preserving_recovery(format!(
                        "{error}；保存失败，已为安全自动锁定；未保存修改已保留，重新解锁后可恢复"
                    ));
                } else if after_save.is_some() {
                    self.failed_action = after_save;
                }
            }
            JobMessage::VersionAcknowledged {
                path,
                file_version,
                result,
            } => {
                if self.path.as_ref() != Some(&path)
                    || self.file_version.as_ref() != Some(&file_version)
                {
                    self.status = Some(StatusMessage::error(
                        "版本确认结果对应的密码本状态已变化，已忽略",
                    ));
                    return;
                }
                match result {
                    Ok(update) => self.finish_version_acknowledgement(update),
                    Err(error) => {
                        self.status =
                            Some(StatusMessage::error(format!("无法更新版本记录: {error}")));
                    }
                }
            }
        }
    }

    fn clear_password_fields(&mut self) {
        self.password_input.wipe();
        self.confirmation_input.wipe();
        self.password_input = LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES);
        self.confirmation_input = LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES);
        self.show_passwords = false;
        reset_text_edit_state(&self.ui_ctx, PASSWORD_FIELD_ID, 0);
        reset_text_edit_state(&self.ui_ctx, CONFIRMATION_FIELD_ID, 0);
    }

    fn acknowledge_version(&mut self) {
        if self.busy.is_some() {
            return;
        }
        let (Some(path), Some(file_version)) = (&self.path, &self.file_version) else {
            self.status = Some(StatusMessage::error("当前密码本版本信息不可用"));
            return;
        };
        let job_path = path.clone();
        let job_file_version = file_version.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let result = vault::acknowledge_current_version_cancellable(
                &job_path,
                &job_file_version,
                &|| job_cancel.load(Ordering::Acquire),
            )
            .map_err(|error| format!("{error:#}"));
            let _ = sender.send(JobMessage::VersionAcknowledged {
                path: job_path,
                file_version: job_file_version,
                result,
            });
        });
        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在确认密码本版本",
            after_save: None,
            kind: JobKind::AcknowledgeVersion,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.status = None;
    }

    fn finish_version_acknowledgement(&mut self, update: vault::VersionRecordUpdate) {
        self.rollback_warning = None;
        if self.recovery_conflict {
            // Accepting the current disk version is an explicit conflict
            // decision. The draft remains dirty and future saves are based on
            // the accepted disk version.
            self.recovery_path = None;
            self.recovery_base_version = None;
            self.recovery_conflict = false;
        }
        self.status = Some(if let Some(warning) = update.warning {
            StatusMessage::error(format!(
                "已接受当前密码本版本，但版本记录持久化状态不确定: {warning}"
            ))
        } else {
            StatusMessage::info(format!(
                "已接受当前密码本版本，本地版本代数更新为 {}",
                update.generation
            ))
        });
    }

    fn current_target(&self) -> Result<(PathBuf, PathKind), String> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| "无法确定固定密码本位置".to_owned())?;
        let kind = vault::path_kind(path).map_err(|error| error.to_string())?;
        Ok((path.clone(), kind))
    }

    fn unlock(&mut self) {
        let result = self.current_target();
        let (path, kind) = match result {
            Ok(value) => value,
            Err(error) => {
                self.status = Some(StatusMessage::error(error));
                return;
            }
        };
        if kind != PathKind::File {
            self.status = Some(StatusMessage::error("固定位置没有可解锁的密码本文件"));
            return;
        }
        if self.password_input.is_empty() {
            self.status = Some(StatusMessage::error("请输入主密码"));
            return;
        }
        if self.password_input.len() > MAX_MASTER_PASSWORD_BYTES {
            self.status = Some(StatusMessage::error("主密码长度超出限制"));
            return;
        }
        if let Some(blocked_until) = self.unlock_blocked_until {
            if Instant::now() < blocked_until {
                self.status = Some(StatusMessage::error("解锁尝试过于频繁，请稍后再试"));
                return;
            }
        }

        let job_password = LockedBytes::new(self.password_input.as_bytes().to_vec());
        self.password_input.wipe();
        let job_path = path.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::open_password_book_cancellable(
                &job_path,
                job_password.as_ref(),
                || job_cancel.load(Ordering::Acquire),
            ) {
                Ok(_) if job_cancel.load(Ordering::Acquire) => {
                    JobMessage::Cancelled { content: None }
                }
                Ok((content, session_key, file_version)) => {
                    let rollback_status =
                        vault::rollback_status_cancellable(&job_path, &file_version, &|| {
                            job_cancel.load(Ordering::Acquire)
                        });
                    if job_cancel.load(Ordering::Acquire) {
                        JobMessage::Cancelled { content: None }
                    } else {
                        JobMessage::Unlocked {
                            content,
                            session_key,
                            file_version,
                            rollback_warning: rollback_status.warning(),
                            path: job_path,
                        }
                    }
                }
                Err(_) if job_cancel.load(Ordering::Acquire) => {
                    JobMessage::Cancelled { content: None }
                }
                Err(error) => JobMessage::Failed {
                    error: error.to_string(),
                    content: None,
                },
            };
            drop(job_password);
            let _ = sender.send(message);
        });

        self.path = Some(path);
        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在验证并解密",
            after_save: None,
            kind: JobKind::Unlock,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.status = None;
    }

    fn create(&mut self) {
        if self.recovery_content.is_some() {
            self.status = Some(StatusMessage::error(
                "请先解锁恢复未保存内容，或明确放弃恢复内容后再创建密码本",
            ));
            return;
        }
        let result = self.current_target();
        let (path, kind) = match result {
            Ok(value) => value,
            Err(error) => {
                self.status = Some(StatusMessage::error(error));
                return;
            }
        };
        if kind != PathKind::Missing {
            self.status = Some(StatusMessage::error("该文件已经存在，请直接解锁"));
            return;
        }

        let password_text = std::str::from_utf8(self.password_input.as_bytes()).unwrap_or_default();
        if password_text.chars().count() < MIN_MASTER_PASSWORD_CHARS {
            self.status = Some(StatusMessage::error(format!(
                "主密码至少需要 {MIN_MASTER_PASSWORD_CHARS} 个字符"
            )));
            return;
        }
        if self.password_input.len() > MAX_MASTER_PASSWORD_BYTES {
            self.status = Some(StatusMessage::error("主密码不能超过 1024 字节"));
            return;
        }
        if let Err(message) = vault::validate_master_password(password_text) {
            self.status = Some(StatusMessage::error(message));
            return;
        }
        if self.password_input.as_bytes() != self.confirmation_input.as_bytes() {
            self.status = Some(StatusMessage::error("两次输入的主密码不一致"));
            return;
        }

        let job_password = LockedBytes::new(self.password_input.as_bytes().to_vec());
        self.password_input.wipe();
        self.confirmation_input.wipe();
        let job_path = path.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::create_password_book_cancellable(
                &job_path,
                job_password.as_ref(),
                || job_cancel.load(Ordering::Acquire),
            ) {
                Ok((session_key, file_version, storage_warning)) => JobMessage::Created {
                    session_key,
                    marker_warning: version_record_warning(
                        vault::record_current_version_cancellable(
                            &job_path,
                            &file_version,
                            &|| job_cancel.load(Ordering::Acquire),
                        ),
                    ),
                    file_version,
                    path: job_path,
                    storage_warning,
                },
                Err(_) if job_cancel.load(Ordering::Acquire) => {
                    JobMessage::Cancelled { content: None }
                }
                Err(error) => JobMessage::Failed {
                    error: error.to_string(),
                    content: None,
                },
            };
            drop(job_password);
            let _ = sender.send(message);
        });

        self.path = Some(path);
        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在创建加密密码本",
            after_save: None,
            kind: JobKind::Create,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.status = None;
    }

    fn save(&mut self, after_save: Option<PendingAction>) {
        #[cfg(target_os = "android")]
        if !self.sync_active_input() {
            return;
        }
        if self.rollback_warning.is_some() {
            self.status = Some(StatusMessage::error("请先确认当前密码本版本，再保存修改"));
            return;
        }
        if self.recovery_conflict {
            self.status = Some(StatusMessage::error(
                "恢复草稿基于旧版本，不能自动覆盖当前密码本；请先明确接受当前版本或放弃恢复草稿",
            ));
            return;
        }
        if self.busy.is_some() {
            return;
        }
        #[cfg(target_os = "android")]
        self.clear_password_bridge();
        let (Some(path), Some(session_key), Some(file_version)) =
            (&self.path, &self.session_key, &self.file_version)
        else {
            self.status = Some(StatusMessage::error("密码本尚未解锁"));
            return;
        };

        let job_path = path.clone();
        let job_session_key = session_key.clone();
        let job_file_version = file_version.clone();
        let revision = self.content_revision;
        let content = std::mem::replace(&mut self.content, LockedText::new(String::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::save_password_book_cancellable(
                &job_path,
                &job_session_key,
                content.as_str(),
                &job_file_version,
                || job_cancel.load(Ordering::Acquire),
            ) {
                Ok((file_version, storage_warning)) => JobMessage::Saved {
                    marker_warning: version_record_warning(
                        vault::record_current_version_cancellable(
                            &job_path,
                            &file_version,
                            &|| job_cancel.load(Ordering::Acquire),
                        ),
                    ),
                    file_version,
                    path: job_path,
                    revision,
                    storage_warning,
                    content,
                },
                Err(_) if job_cancel.load(Ordering::Acquire) => JobMessage::Cancelled {
                    content: Some(content),
                },
                Err(error) => JobMessage::Failed {
                    error: error.to_string(),
                    content: Some(content),
                },
            };
            drop(job_session_key);
            let _ = sender.send(message);
        });

        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在加密保存",
            after_save,
            kind: JobKind::Save,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.pending_action = None;
        self.status = None;
    }

    fn request_action(&mut self, action: PendingAction) {
        if self.busy.is_some()
            || self.close_failure_dialog
            || self.rollback_warning.is_some()
            || self.recovery_conflict
        {
            return;
        }
        #[cfg(target_os = "android")]
        if !self.sync_active_input() {
            return;
        }
        if self.dirty {
            self.pending_action = Some(action);
        } else {
            self.perform_action(action);
        }
    }

    fn perform_action(&mut self, _action: PendingAction) {
        self.lock_current();
    }

    fn perform_action_after_save(&mut self, action: PendingAction) {
        let saved_status = self.status.take();
        self.perform_action(action);
        if let Some(status) = saved_status {
            self.status = Some(status_after_lock(status));
        }
    }

    fn lock_preserving_recovery(&mut self, message: impl Into<String>) {
        let recovery = std::mem::replace(&mut self.content, LockedText::new(String::new()));
        let recovery_path = self.recovery_path.clone().or_else(|| self.path.clone());
        let recovery_base_version = self
            .recovery_base_version
            .clone()
            .or_else(|| self.file_version.clone());
        self.lock_current();
        if let Some(mut previous) = self.recovery_content.take() {
            previous.wipe();
        }
        self.recovery_content = Some(recovery);
        self.recovery_path = recovery_path;
        self.recovery_base_version = recovery_base_version;
        if self.recovery_path.is_none() || self.recovery_base_version.is_none() {
            self.recovery_conflict = true;
        }
        self.status = Some(StatusMessage::error(message));
    }

    fn clear_content_history(&mut self) {
        clear_locked_history(&mut self.content_undo);
        clear_locked_history(&mut self.content_redo);
    }

    fn handle_content_history_shortcuts(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor
            || self.busy.is_some()
            || self.rollback_warning.is_some()
            || self.recovery_conflict
            || self.pending_action.is_some()
            || self.failed_action.is_some()
            || self.close_failure_dialog
            || self.recovery_discard_confirm
        {
            return;
        }
        let redo_requested = ctx.input_mut(|input| {
            input.consume_key(
                egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
                egui::Key::Z,
            ) || input.consume_key(egui::Modifiers::COMMAND, egui::Key::Y)
        });
        if redo_requested {
            self.restore_content_history(ctx, false);
        } else if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::Z)) {
            self.restore_content_history(ctx, true);
        }
    }

    fn restore_content_history(&mut self, ctx: &egui::Context, undo: bool) {
        let (source, destination) = if undo {
            (&mut self.content_undo, &mut self.content_redo)
        } else {
            (&mut self.content_redo, &mut self.content_undo)
        };
        let Some(previous) = source.pop() else {
            return;
        };
        let current = std::mem::replace(&mut self.content, previous);
        push_bounded_history(destination, current);
        self.content_revision = self.content_revision.wrapping_add(1);
        self.dirty = true;
        self.invalidate_search_content();
        reset_text_edit_state(ctx, CONTENT_EDITOR_ID, 0);
        self.status = Some(StatusMessage::info(if undo {
            "已撤销正文修改"
        } else {
            "已重做正文修改"
        }));
    }

    fn lock_current(&mut self) {
        self.clear_password_bridge();
        self.content.wipe();
        self.clear_content_history();
        reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
        self.session_key = None;
        self.file_version = None;
        self.dirty = false;
        self.search.wipe();
        self.search_cache = None;
        self.search_snapshot = None;
        self.search_job = None;
        self.search_jump_job = None;
        self.pending_search_target = None;
        self.search_debounce_since = None;
        reset_text_edit_state(&self.ui_ctx, SEARCH_FIELD_ID, 0);
        self.clear_password_fields();
        self.screen = Screen::Locked;
        self.pending_action = None;
        self.failed_action = None;
        self.close_failure_dialog = false;
        self.rollback_warning = None;
        self.status = Some(StatusMessage::info("密码本已锁定"));
    }

    fn invalidate_search_query(&mut self) {
        self.search_cache = None;
        self.search_job = None;
        self.search_jump_job = None;
        self.pending_search_target = None;
        self.search_debounce_since = Some(Instant::now());
    }

    fn invalidate_search_content(&mut self) {
        self.search_cache = None;
        self.search_snapshot = None;
        self.search_job = None;
        self.search_jump_job = None;
        self.pending_search_target = None;
        self.search_debounce_since = Some(Instant::now());
    }

    fn search_match_count(&mut self, ctx: &egui::Context) -> Option<usize> {
        if self.search.is_empty() {
            self.search_job = None;
            self.pending_search_target = None;
            return Some(0);
        }
        let query_fingerprint: [u8; 32] = Blake2s256::digest(self.search.as_bytes()).into();
        if let Some((revision, fingerprint, count)) = self.search_cache {
            if revision == self.content_revision && fingerprint == query_fingerprint {
                return Some(count);
            }
        }

        if let Some(since) = self.search_debounce_since {
            let elapsed = since.elapsed();
            if elapsed < SEARCH_DEBOUNCE {
                ctx.request_repaint_after(SEARCH_DEBOUNCE - elapsed);
                return None;
            }
            self.search_debounce_since = None;
        }

        let revision = self.content_revision;
        if let Some(job) = &self.search_job {
            if job.revision == revision && job.fingerprint == query_fingerprint {
                match job.receiver.try_recv() {
                    Ok(result) => {
                        self.search_job = None;
                        if let Some(outcome) = result.outcome {
                            let count = outcome.count;
                            self.search_cache = Some((result.revision, result.fingerprint, count));
                            return Some(count);
                        }
                    }
                    Err(TryRecvError::Empty) => {
                        ctx.request_repaint_after(Duration::from_millis(40));
                        return None;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.search_job = None;
                    }
                }
            } else {
                self.search_job = None;
            }
        }

        let snapshot = match &self.search_snapshot {
            Some((snapshot_revision, snapshot)) if *snapshot_revision == revision => {
                snapshot.clone()
            }
            _ => {
                let snapshot = Arc::new(LockedBytes::new(self.content.as_bytes().to_vec()));
                self.search_snapshot = Some((revision, snapshot.clone()));
                snapshot
            }
        };
        let query = LockedBytes::new(self.search.as_bytes().to_vec());
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        let handle = thread::spawn(move || {
            let outcome = {
                let snapshot_text =
                    std::str::from_utf8(snapshot.as_ref().as_ref()).unwrap_or_default();
                let query_text = std::str::from_utf8(query.as_ref()).unwrap_or_default();
                search_text_cancellable(snapshot_text, query_text, None, || {
                    worker_cancel.load(Ordering::Acquire)
                })
            };
            drop(query);
            drop(snapshot);
            if !worker_cancel.load(Ordering::Acquire) {
                let _ = sender.send(SearchResult {
                    revision,
                    fingerprint: query_fingerprint,
                    outcome,
                });
            }
        });
        self.search_job = Some(SearchJob {
            receiver,
            revision,
            fingerprint: query_fingerprint,
            cancel,
            handle: Some(handle),
        });
        ctx.request_repaint_after(Duration::from_millis(40));
        None
    }

    fn editor_search_cursor(&self, ctx: &egui::Context, direction: SearchDirection) -> usize {
        let Some(state) = egui::TextEdit::load_state(ctx, egui::Id::unique(CONTENT_EDITOR_ID))
        else {
            return 0;
        };
        let Some(range) = state.cursor.char_range() else {
            return 0;
        };
        let [start, end] = range.sorted_cursors();
        match direction {
            SearchDirection::Forward => end.index.0,
            SearchDirection::Backward => start.index.0,
        }
    }

    fn request_search_jump(&mut self, ctx: &egui::Context, direction: SearchDirection) {
        if self.search.is_empty() {
            return;
        }
        let revision = self.content_revision;
        let query_fingerprint: [u8; 32] = Blake2s256::digest(self.search.as_bytes()).into();
        let snapshot = match &self.search_snapshot {
            Some((snapshot_revision, snapshot)) if *snapshot_revision == revision => {
                snapshot.clone()
            }
            _ => {
                let snapshot = Arc::new(LockedBytes::new(self.content.as_bytes().to_vec()));
                self.search_snapshot = Some((revision, snapshot.clone()));
                snapshot
            }
        };
        let query = LockedBytes::new(self.search.as_bytes().to_vec());
        let request = SearchJumpRequest {
            cursor_char: self.editor_search_cursor(ctx, direction),
            direction,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        let handle = thread::spawn(move || {
            let outcome = {
                let snapshot_text =
                    std::str::from_utf8(snapshot.as_ref().as_ref()).unwrap_or_default();
                let query_text = std::str::from_utf8(query.as_ref()).unwrap_or_default();
                search_text_cancellable(snapshot_text, query_text, Some(request), || {
                    worker_cancel.load(Ordering::Acquire)
                })
            };
            drop(query);
            drop(snapshot);
            if !worker_cancel.load(Ordering::Acquire) {
                let _ = sender.send(SearchResult {
                    revision,
                    fingerprint: query_fingerprint,
                    outcome,
                });
            }
        });
        self.search_jump_job = Some(SearchJob {
            receiver,
            revision,
            fingerprint: query_fingerprint,
            cancel,
            handle: Some(handle),
        });
        self.pending_search_target = None;
        ctx.request_repaint_after(Duration::from_millis(40));
    }

    fn poll_search_jump(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.search_jump_job else {
            return;
        };
        let query_fingerprint: [u8; 32] = Blake2s256::digest(self.search.as_bytes()).into();
        if job.revision != self.content_revision
            || job.fingerprint != query_fingerprint
            || self.search.is_empty()
        {
            self.search_jump_job = None;
            return;
        }
        match job.receiver.try_recv() {
            Ok(result) => {
                self.search_jump_job = None;
                let Some(outcome) = result.outcome else {
                    return;
                };
                self.search_cache = Some((result.revision, result.fingerprint, outcome.count));
                if let Some(target) = outcome.target {
                    self.pending_search_target = Some(target);
                    self.status = Some(StatusMessage::info(format!(
                        "已跳转到第 {} 处匹配（共 {} 处）",
                        target.ordinal, outcome.count
                    )));
                    ctx.request_repaint();
                } else {
                    self.pending_search_target = None;
                    self.status = Some(StatusMessage::error("没有可跳转的匹配"));
                }
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(40));
            }
            Err(TryRecvError::Disconnected) => {
                self.search_jump_job = None;
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor
            || self.busy.is_some()
            || self.rollback_warning.is_some()
            || self.recovery_conflict
        {
            return;
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::S)) {
            self.save(None);
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::L)) {
            self.request_action(PendingAction::Lock);
        }
    }

    #[cfg(target_os = "android")]
    fn handle_android_back_button(&mut self, ctx: &egui::Context) {
        if !ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
            return;
        }
        match self.screen {
            Screen::Editor => self.request_action(PendingAction::Lock),
            Screen::Locked => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
        }
    }

    fn note_activity(&mut self, ctx: &egui::Context) {
        if ctx.input(|input| !input.events.is_empty()) {
            self.last_activity_boot = boot_time();
        }
    }

    fn refresh_unlock_cooldown(&mut self, ctx: &egui::Context) {
        let Some(until) = self.unlock_blocked_until else {
            return;
        };
        let now = Instant::now();
        if now < until {
            ctx.request_repaint_after(until - now);
        } else {
            self.unlock_blocked_until = None;
            ctx.request_repaint();
        }
    }

    fn maybe_idle_lock(&mut self, ctx: &egui::Context) {
        self.maybe_idle_lock_at(ctx, boot_time());
    }

    fn maybe_idle_lock_at(&mut self, ctx: &egui::Context, now: Duration) {
        if self.screen != Screen::Editor || self.busy.is_some() || self.close_after_save {
            return;
        }
        let idle_elapsed = now.saturating_sub(self.last_activity_boot);
        #[cfg(target_os = "android")]
        let should_auto_lock = idle_elapsed >= IDLE_LOCK_TIMEOUT;
        #[cfg(not(target_os = "android"))]
        let should_auto_lock = {
            let focused = ctx.input(|input| window_is_focused_for_lock(&input.raw));
            if focused {
                self.focus_lost_since_boot = None;
            } else {
                self.focus_lost_since_boot.get_or_insert(now);
            }
            let focus_elapsed = self
                .focus_lost_since_boot
                .map(|since| now.saturating_sub(since))
                .unwrap_or_default();
            idle_elapsed >= IDLE_LOCK_TIMEOUT || focus_elapsed >= FOCUS_LOCK_TIMEOUT
        };
        #[cfg(target_os = "android")]
        let auto_lock_reason = "长时间无操作";
        #[cfg(not(target_os = "android"))]
        let auto_lock_reason = "窗口空闲或失去焦点";
        if should_auto_lock {
            if self.rollback_warning.is_some() || self.recovery_conflict {
                self.lock_preserving_recovery(
                    "版本告警阻止自动保存，密码本已安全锁定；未保存修改已保留，重新解锁后可恢复",
                );
            } else if self.dirty {
                self.status = Some(StatusMessage::info(format!(
                    "{auto_lock_reason}，正在保存并自动锁定"
                )));
                self.save(Some(PendingAction::AutoLock));
            } else {
                self.lock_current();
                self.status = Some(StatusMessage::info(format!(
                    "{auto_lock_reason}，密码本已自动锁定"
                )));
            }
        } else {
            let idle_remaining = IDLE_LOCK_TIMEOUT.saturating_sub(idle_elapsed);
            #[cfg(target_os = "android")]
            let repaint_after = idle_remaining;
            #[cfg(not(target_os = "android"))]
            let repaint_after = {
                let focus_elapsed = self
                    .focus_lost_since_boot
                    .map(|since| now.saturating_sub(since))
                    .unwrap_or_default();
                let focus_remaining = self
                    .focus_lost_since_boot
                    .map(|_| FOCUS_LOCK_TIMEOUT.saturating_sub(focus_elapsed))
                    .unwrap_or(idle_remaining);
                idle_remaining.min(focus_remaining)
            };
            ctx.request_repaint_after(repaint_after);
        }
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|input| input.viewport().close_requested()) || self.allow_close {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        if self.close_failure_dialog
            || self.pending_action.is_some()
            || self.failed_action.is_some()
        {
            return;
        }
        self.request_close(false);
    }

    fn request_close(&mut self, from_signal: bool) {
        if from_signal {
            self.signal_shutdown = true;
        }
        #[cfg(target_os = "android")]
        if !self.sync_active_input() {
            return;
        }
        if self.recovery_content.is_some() {
            self.recovery_discard_confirm = true;
            self.status = Some(StatusMessage::error(if from_signal {
                "退出信号到达，但自动恢复草稿仍保留在内存中；请明确保留或放弃后再退出"
            } else {
                "自动锁定前未能保存的内容仍保留在内存中；请先解锁恢复并保存，或继续编辑后再退出"
            }));
            return;
        }
        if self.recovery_conflict {
            self.close_failure_dialog = true;
            self.status = Some(StatusMessage::error(if from_signal {
                "退出信号到达，但恢复草稿存在版本冲突；请明确处理后再退出"
            } else {
                "恢复草稿基于旧版本，无法安全自动保存；请明确处理冲突后再退出"
            }));
            return;
        }
        if self.screen == Screen::Editor {
            if self.dirty {
                self.close_after_save = true;
                if self.busy.is_none() {
                    self.save(None);
                } else {
                    self.status = Some(StatusMessage::info("正在保存修改，完成后退出"));
                }
            } else {
                self.allow_close = true;
            }
        } else {
            self.allow_close = true;
        }
    }

    fn handle_shutdown_signal(&mut self, ctx: &egui::Context) {
        if signals::shutdown_requested() && !self.signal_shutdown {
            self.request_close(true);
        }
        if signals::supported() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn run_lifecycle(&mut self, ctx: &egui::Context) {
        self.poll_job(ctx);
        self.poll_search_jump(ctx);
        self.handle_close_request(ctx);
        self.handle_shutdown_signal(ctx);
        self.refresh_unlock_cooldown(ctx);
        self.maybe_idle_lock(ctx);
        self.content.ensure_locked();
        self.password_input.ensure_locked();
        self.confirmation_input.ensure_locked();
        self.search.ensure_locked();
        if let Some(recovery) = &mut self.recovery_content {
            recovery.ensure_locked();
        }
        if self.allow_close {
            self.clear_sensitive_state_for_close(ctx);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn clear_sensitive_state_for_close(&mut self, ctx: &egui::Context) {
        self.clear_password_bridge();
        self.clear_password_fields();
        self.content.wipe();
        if let Some(mut recovery) = self.recovery_content.take() {
            recovery.wipe();
        }
        self.search.wipe();
        self.search_cache = None;
        self.search_snapshot = None;
        self.search_job = None;
        self.search_jump_job = None;
        self.pending_search_target = None;
        self.search_debounce_since = None;
        self.clear_content_history();
        self.recovery_path = None;
        self.recovery_base_version = None;
        self.recovery_conflict = false;
        reset_text_edit_state(ctx, CONTENT_EDITOR_ID, 0);
        reset_text_edit_state(ctx, SEARCH_FIELD_ID, 0);
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn apply_password_bridge_text(&mut self, field: PasswordField, mut text: String) {
        let too_long = text.len() > MAX_MASTER_PASSWORD_BYTES
            && truncate_utf8_to_bytes(&mut text, MAX_MASTER_PASSWORD_BYTES);
        let target = match field {
            PasswordField::Primary => &mut self.password_input,
            PasswordField::Confirmation => &mut self.confirmation_input,
        };
        if target.as_str() != text {
            let previous = std::mem::replace(target, LockedText::new(text));
            drop(previous);
        }
        if too_long {
            self.status = Some(StatusMessage::error("主密码不能超过 1024 字节"));
        }
    }

    #[cfg(target_os = "android")]
    fn apply_content_bridge_text(&mut self, mut text: String) {
        if self.screen != Screen::Editor {
            return;
        }
        let too_long = text.len() > MAX_EDITOR_CONTENT_BYTES
            && truncate_utf8_to_bytes(&mut text, MAX_EDITOR_CONTENT_BYTES);
        if self.content.as_str() == text {
            if too_long {
                self.status = Some(StatusMessage::error(
                    "密码本内容超过 64 MiB，超限部分已拒绝",
                ));
                self.ime_controller
                    .replace_active_text(self.content.as_str());
            }
            return;
        }
        push_bounded_history(
            &mut self.content_undo,
            LockedText::new(self.content.as_str().to_owned()),
        );
        clear_locked_history(&mut self.content_redo);
        let previous = std::mem::replace(&mut self.content, LockedText::new(text));
        drop(previous);
        self.content_revision = self.content_revision.wrapping_add(1);
        self.dirty = true;
        self.last_activity_boot = boot_time();
        if too_long {
            self.status = Some(StatusMessage::error(
                "密码本内容超过 64 MiB，超限部分已拒绝",
            ));
        } else {
            self.status = None;
        }
        self.invalidate_search_content();
        if let Some(mut state) =
            egui::TextEdit::load_state(&self.ui_ctx, egui::Id::unique(CONTENT_EDITOR_ID))
        {
            let range = egui::text::CCursorRange::one(egui::text::CCursor::end_of_str(
                self.content.as_str(),
            ));
            state.cursor.set_char_range(Some(range));
            state.store(&self.ui_ctx, egui::Id::unique(CONTENT_EDITOR_ID));
        }
        self.ui_ctx.request_repaint();
        if too_long {
            self.ime_controller
                .replace_active_text(self.content.as_str());
        }
    }

    #[cfg(target_os = "android")]
    fn apply_input_bridge_text(&mut self, target: InputTarget, text: String) {
        match target {
            InputTarget::Password(field) => self.apply_password_bridge_text(field, text),
            InputTarget::Content => self.apply_content_bridge_text(text),
        }
    }

    #[cfg(target_os = "android")]
    fn delete_password_character(&mut self, field: PasswordField) {
        if self.active_password_field != Some(field) {
            return;
        }
        let source = match field {
            PasswordField::Primary => &self.password_input,
            PasswordField::Confirmation => &self.confirmation_input,
        };
        let Some((last_boundary, _)) = source.char_indices().next_back() else {
            return;
        };
        let mut updated = source.as_str().to_owned();
        updated.truncate(last_boundary);
        self.ime_controller.replace_active_text(&updated);
        let target = match field {
            PasswordField::Primary => &mut self.password_input,
            PasswordField::Confirmation => &mut self.confirmation_input,
        };
        let previous = std::mem::replace(target, LockedText::new(updated));
        drop(previous);
    }

    fn clear_password_bridge(&mut self) {
        self.active_password_field = None;
        self.ime_controller.clear_focus();
    }

    #[cfg(target_os = "android")]
    fn sync_active_input(&mut self) -> bool {
        if !self.ime_controller.needs_poll() {
            return true;
        }
        let Some((target, text)) = self.ime_controller.flush_input() else {
            self.status = Some(StatusMessage::error("无法同步输入法内容，请重试"));
            return false;
        };
        self.apply_input_bridge_text(target, text);
        true
    }

    #[cfg(target_os = "android")]
    fn focus_content_editor(&mut self) {
        if !self.sync_active_input() {
            return;
        }
        self.active_password_field = None;
        self.ime_controller.focus_content(self.content.as_str());
    }

    fn render_locked(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default()
            .frame(egui::Frame::default().fill(BACKGROUND))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("latchbook_unlock_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let viewport_width = ui.available_width();
                        let compact = viewport_width < 600.0;
                        let edge_space = if compact { 12.0 } else { 24.0 };
                        let card_margin_x = if compact { 16 } else { 30 };
                        let card_margin_y = if compact { 20 } else { 26 };
                        let card_width =
                            (viewport_width - edge_space * 2.0 - (card_margin_x * 2) as f32)
                                .clamp(240.0, 520.0);
                        let top_space = (ui.available_height() * 0.10).clamp(12.0, 90.0);
                        ui.add_space(top_space);
                        ui.vertical_centered(|ui| {
                            egui::Frame::default()
                                .fill(CARD)
                                .stroke(egui::Stroke::new(1.0_f32, BORDER))
                                .corner_radius(egui::CornerRadius::same(18))
                                .inner_margin(egui::Margin::symmetric(card_margin_x, card_margin_y))
                                .show(ui, |ui| {
                                    ui.set_width(card_width);
                                    let target = self.current_target();
                                    ui.vertical_centered(|ui| {
                                        render_security_badge(ui);
                                        ui.add_space(10.0);
                                        ui.label(
                                            RichText::new("LATCHBOOK").size(12.0).color(ACCENT),
                                        );
                                        ui.add_space(4.0);
                                        ui.heading(
                                            RichText::new("密码本")
                                                .size(if compact { 28.0 } else { 32.0 })
                                                .strong(),
                                        );
                                        ui.label(
                                            RichText::new("本地加密 · 仅在此设备保存")
                                                .color(MUTED)
                                                .size(14.0),
                                        );
                                    });
                                    ui.add_space(16.0);
                                    ui.label(RichText::new("主密码").strong());
                                    let creating = matches!(&target, Ok((_, PathKind::Missing)));
                                    let enter_pressed;

                                    #[cfg(not(target_os = "android"))]
                                    {
                                        let mut password_buffer = ByteLimitedText::locked(
                                            &mut self.password_input,
                                            MAX_MASTER_PASSWORD_BYTES,
                                        );
                                        let password_response = ui
                                            .add_enabled_ui(self.busy.is_none(), |ui| {
                                                ui.add_sized(
                                                    [ui.available_width(), 44.0],
                                                    egui::TextEdit::singleline(
                                                        &mut password_buffer,
                                                    )
                                                    .id(egui::Id::unique(PASSWORD_FIELD_ID))
                                                    .password(!self.show_passwords)
                                                    .char_limit(usize::MAX)
                                                    .hint_text("至少 12 个字符")
                                                    .desired_width(f32::INFINITY),
                                                )
                                            })
                                            .inner;
                                        let password_truncated = password_buffer.truncated;
                                        let mut confirmation_truncated = false;
                                        let confirmation_response = if creating {
                                            ui.add_space(10.0);
                                            ui.label(RichText::new("确认主密码").strong());
                                            let mut confirmation_buffer = ByteLimitedText::locked(
                                                &mut self.confirmation_input,
                                                MAX_MASTER_PASSWORD_BYTES,
                                            );
                                            let response = ui
                                                .add_enabled_ui(self.busy.is_none(), |ui| {
                                                    ui.add_sized(
                                                        [ui.available_width(), 44.0],
                                                        egui::TextEdit::singleline(
                                                            &mut confirmation_buffer,
                                                        )
                                                        .id(egui::Id::unique(CONFIRMATION_FIELD_ID))
                                                        .password(!self.show_passwords)
                                                        .char_limit(usize::MAX)
                                                        .hint_text("再次输入主密码")
                                                        .desired_width(f32::INFINITY),
                                                    )
                                                })
                                                .inner;
                                            confirmation_truncated = confirmation_buffer.truncated;
                                            Some(response)
                                        } else {
                                            None
                                        };
                                        if password_truncated
                                            || (password_response.changed()
                                                && truncate_utf8_to_bytes(
                                                    &mut self.password_input,
                                                    MAX_MASTER_PASSWORD_BYTES,
                                                ))
                                        {
                                            self.status = Some(StatusMessage::error(
                                                "主密码不能超过 1024 字节",
                                            ));
                                        }
                                        if confirmation_truncated
                                            || (confirmation_response
                                                .is_some_and(|response| response.changed())
                                                && truncate_utf8_to_bytes(
                                                    &mut self.confirmation_input,
                                                    MAX_MASTER_PASSWORD_BYTES,
                                                ))
                                        {
                                            self.status = Some(StatusMessage::error(
                                                "主密码不能超过 1024 字节",
                                            ));
                                        }
                                        enter_pressed = password_response.lost_focus()
                                            && ui
                                                .input(|input| input.key_pressed(egui::Key::Enter));
                                    }

                                    #[cfg(target_os = "android")]
                                    {
                                        enter_pressed = false;
                                        match render_secure_password_field(
                                            ui,
                                            self.password_input.as_str(),
                                            self.show_passwords,
                                            self.busy.is_none(),
                                            self.active_password_field
                                                == Some(PasswordField::Primary),
                                            "输入主密码",
                                        ) {
                                            SecurePasswordAction::Focus => {
                                                if self.sync_active_input() {
                                                    self.active_password_field =
                                                        Some(PasswordField::Primary);
                                                    self.ime_controller.focus_password(
                                                        PasswordField::Primary,
                                                        self.password_input.as_str(),
                                                    );
                                                }
                                            }
                                            SecurePasswordAction::Delete => {
                                                self.delete_password_character(
                                                    PasswordField::Primary,
                                                );
                                            }
                                            SecurePasswordAction::None => {}
                                        }
                                        if creating {
                                            ui.add_space(10.0);
                                            ui.label(RichText::new("确认主密码").strong());
                                            match render_secure_password_field(
                                                ui,
                                                self.confirmation_input.as_str(),
                                                self.show_passwords,
                                                self.busy.is_none(),
                                                self.active_password_field
                                                    == Some(PasswordField::Confirmation),
                                                "再次输入主密码",
                                            ) {
                                                SecurePasswordAction::Focus => {
                                                    if self.sync_active_input() {
                                                        self.active_password_field =
                                                            Some(PasswordField::Confirmation);
                                                        self.ime_controller.focus_password(
                                                            PasswordField::Confirmation,
                                                            self.confirmation_input.as_str(),
                                                        );
                                                    }
                                                }
                                                SecurePasswordAction::Delete => {
                                                    self.delete_password_character(
                                                        PasswordField::Confirmation,
                                                    );
                                                }
                                                SecurePasswordAction::None => {}
                                            }
                                        }
                                    }

                                    ui.horizontal(|ui| {
                                        ui.add_enabled(
                                            self.busy.is_none(),
                                            egui::Checkbox::new(
                                                &mut self.show_passwords,
                                                "显示密码",
                                            ),
                                        );
                                    });
                                    ui.label(
                                        RichText::new("主密码不会被保存，遗失后无法恢复")
                                            .color(MUTED)
                                            .size(12.0),
                                    );

                                    ui.add_space(12.0);
                                    let unlock_blocked = !creating
                                        && self
                                            .unlock_blocked_until
                                            .is_some_and(|until| Instant::now() < until);
                                    let enabled = self.busy.is_none() && !unlock_blocked;
                                    let label = if creating {
                                        "创建并打开"
                                    } else {
                                        "解锁密码本"
                                    };
                                    let clicked = ui
                                        .add_enabled(
                                            enabled,
                                            egui::Button::new(
                                                RichText::new(label)
                                                    .strong()
                                                    .color(egui::Color32::BLACK),
                                            )
                                            .fill(ACCENT)
                                            .min_size(egui::vec2(ui.available_width(), 48.0)),
                                        )
                                        .clicked();
                                    if enabled && (clicked || enter_pressed) {
                                        #[cfg(target_os = "android")]
                                        let password_synced = self.sync_active_input();
                                        #[cfg(not(target_os = "android"))]
                                        let password_synced = true;
                                        if password_synced {
                                            self.clear_password_bridge();
                                            if creating {
                                                self.create();
                                            } else {
                                                self.unlock();
                                            }
                                        }
                                    }

                                    if let Some(job) = &self.busy {
                                        ui.add_space(10.0);
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            ui.label(
                                                RichText::new(if job.timed_out {
                                                    "后台操作超时，正在安全终止"
                                                } else {
                                                    job.label
                                                })
                                                .color(MUTED),
                                            );
                                        });
                                    }
                                    if self.recovery_content.is_some() {
                                        ui.add_space(10.0);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.colored_label(
                                                ERROR,
                                                "有一份自动锁定前未能保存的正文等待恢复",
                                            );
                                            if ui.button("放弃恢复内容").clicked() {
                                                self.recovery_discard_confirm = true;
                                            }
                                        });
                                    }
                                    if unlock_blocked {
                                        ui.colored_label(ERROR, "连续解锁失败，已暂时限制重试");
                                    }
                                    ui.add_space(14.0);
                                    render_unlock_state(ui, unlock_screen_state(&target));
                                });
                        });
                        ui.add_space(18.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(format!("Latchbook {}", env!("CARGO_PKG_VERSION")))
                                    .small()
                                    .color(MUTED),
                            );
                        });
                        ui.add_space(18.0);
                    });
            });
        clear_text_edit_undoer(ui.ctx(), PASSWORD_FIELD_ID);
        clear_text_edit_undoer(ui.ctx(), CONFIRMATION_FIELD_ID);
    }

    fn render_editor(&mut self, root_ui: &mut egui::Ui) {
        let editor_enabled =
            self.busy.is_none() && self.rollback_warning.is_none() && !self.recovery_conflict;
        let compact = root_ui.available_width() < 600.0;
        let mut lock_clicked = false;
        let mut save_clicked = false;

        egui::Panel::top("latchbook_toolbar")
            .exact_size(68.0)
            .frame(
                egui::Frame::default()
                    .fill(CARD)
                    .inner_margin(egui::Margin::symmetric(if compact { 12 } else { 18 }, 12))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER)),
            )
            .show(root_ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("LATCHBOOK").size(10.0).color(ACCENT));
                        ui.label(
                            RichText::new("密码本")
                                .size(if compact { 20.0 } else { 22.0 })
                                .strong(),
                        );
                    });
                    if !compact {
                        ui.add_space(4.0);
                        if let Some(path) = &self.path {
                            let name = path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .unwrap_or("密码本");
                            ui.label(RichText::new(name).color(MUTED))
                                .on_hover_text(path.display().to_string());
                        }
                    }
                    if self.dirty {
                        ui.label(RichText::new("● 未保存").small().color(ACCENT));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                editor_enabled,
                                egui::Button::new("锁定").min_size(egui::vec2(58.0, 38.0)),
                            )
                            .clicked()
                        {
                            lock_clicked = true;
                        }
                        if ui
                            .add_enabled(
                                editor_enabled && self.dirty,
                                egui::Button::new(RichText::new("保存").strong())
                                    .fill(ACCENT_DARK)
                                    .min_size(egui::vec2(64.0, 38.0)),
                            )
                            .clicked()
                        {
                            save_clicked = true;
                        }
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(BACKGROUND)
                    .inner_margin(egui::Margin::symmetric(if compact { 10 } else { 18 }, 14)),
            )
            .show(root_ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if !compact {
                        ui.label(RichText::new("搜索").color(MUTED));
                    }
                    let mut search_buffer =
                        ByteLimitedText::locked(&mut self.search, MAX_SEARCH_BYTES);
                    let search_response = ui.add_enabled(
                        editor_enabled,
                        egui::TextEdit::singleline(&mut search_buffer)
                            .id(egui::Id::unique(SEARCH_FIELD_ID))
                            .char_limit(usize::MAX)
                            .hint_text(if compact {
                                "搜索密码本"
                            } else {
                                "输入关键词，按 Enter 跳转，Shift+Enter 反向"
                            })
                            .desired_width(
                                (ui.available_width()
                                    - if compact { 54.0 } else { 110.0 })
                                    .max(180.0),
                            ),
                    );
                    let search_truncated = search_buffer.truncated;
                    if search_response.changed() || search_truncated {
                        if search_truncated
                            || truncate_utf8_to_bytes(&mut self.search, MAX_SEARCH_BYTES)
                        {
                            self.status =
                                Some(StatusMessage::error("搜索词不能超过 4096 字节"));
                        }
                        self.invalidate_search_query();
                        self.search.ensure_locked();
                    }
                    if !self.search.is_empty()
                        && ui
                            .add_enabled(editor_enabled, egui::Button::new("清除").small())
                            .clicked()
                    {
                        self.search.wipe();
                        self.invalidate_search_query();
                        self.search.ensure_locked();
                    }
                    if !self.search.is_empty() {
                        match self.search_match_count(ui.ctx()) {
                            Some(matches) => {
                                ui.label(
                                    RichText::new(if matches == 0 {
                                        "0 处匹配".to_owned()
                                    } else if compact {
                                        format!("{matches} 处匹配")
                                    } else {
                                        format!("{matches} 处匹配 · Enter 跳转")
                                    })
                                        .small()
                                        .color(if matches == 0 { MUTED } else { ACCENT }),
                                );
                            }
                            None => {
                                ui.spinner();
                                ui.label(RichText::new("正在后台统计").small().color(MUTED));
                            }
                        }
                    }
                    if editor_enabled
                        && !self.search.is_empty()
                        && search_response.lost_focus()
                        && ui.input(|input| input.key_pressed(egui::Key::Enter))
                    {
                        let direction = if ui.input(|input| input.modifiers.shift) {
                            SearchDirection::Backward
                        } else {
                            SearchDirection::Forward
                        };
                        self.request_search_jump(ui.ctx(), direction);
                    }
                });
                ui.add_space(if compact { 8.0 } else { 10.0 });

                egui::Frame::default()
                    .fill(EDITOR)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER))
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(if compact { 8 } else { 12 }))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("password_editor_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let (mut edit_output, content_truncated) = ui
                                    .add_enabled_ui(editor_enabled, |ui| {
                                    let mut content_buffer =
                                        ByteLimitedText::with_undo_history(
                                            &mut self.content,
                                            MAX_EDITOR_CONTENT_BYTES,
                                            &mut self.content_undo,
                                        );
                                    let output =
                                        egui::TextEdit::multiline(&mut content_buffer)
                                            .id(egui::Id::unique(CONTENT_EDITOR_ID))
                                            .char_limit(usize::MAX)
                                            .code_editor()
                                            .desired_rows(if ui.available_height() < 560.0 {
                                                18
                                            } else {
                                                34
                                            })
                                            .desired_width(f32::INFINITY)
                                            .hint_text(
                                                "网站: example.com\n账号: name@example.com\n密码: ••••••••\n备注:",
                                            )
                                            .show(ui);
                                    (output, content_buffer.truncated)
                                })
                                    .inner;
                                #[cfg(target_os = "android")]
                                if editor_enabled && edit_output.response.clicked() {
                                    self.focus_content_editor();
                                }
                                if editor_enabled {
                                    if let Some(target) = self.pending_search_target.take() {
                                        let range = egui::text::CCursorRange::two(
                                            egui::text::CCursor::new(target.range.start),
                                            egui::text::CCursor::new(target.range.end),
                                        );
                                        let cursor_rect = edit_output.galley.pos_from_cursor(
                                            egui::text::CCursor::new(target.range.start),
                                        );
                                        let galley_offset = edit_output.galley_pos.to_vec2()
                                            - egui::vec2(edit_output.galley.rect.left(), 0.0);
                                        edit_output.state.cursor.set_char_range(Some(range));
                                        edit_output
                                            .state
                                            .store(ui.ctx(), edit_output.response.id);
                                        edit_output.response.request_focus();
                                        ui.scroll_to_rect(
                                            cursor_rect
                                                .translate(galley_offset)
                                                .expand(6.0),
                                            Some(egui::Align::Center),
                                        );
                                        ui.ctx().request_repaint();
                                    }
                                }
                                if edit_output.response.changed() || content_truncated {
                                    clear_locked_history(&mut self.content_redo);
                                    let too_large = content_truncated
                                        || truncate_utf8_to_bytes(
                                            &mut self.content,
                                            MAX_EDITOR_CONTENT_BYTES,
                                        );
                                    self.content_revision =
                                        self.content_revision.wrapping_add(1);
                                    self.dirty = true;
                                    if too_large {
                                        self.status = Some(StatusMessage::error(
                                            "密码本内容超过 64 MiB，超限部分已拒绝",
                                        ));
                                    } else {
                                        self.status = None;
                                    }
                                    self.invalidate_search_content();
                                    #[cfg(target_os = "android")]
                                    if self.ime_controller.needs_poll() {
                                        self.ime_controller
                                            .replace_active_text(self.content.as_str());
                                    }
                                }
                            });
                    });
            });

        if save_clicked {
            self.save(None);
        }
        if lock_clicked {
            self.request_action(PendingAction::Lock);
        }
    }

    fn render_pending_dialog(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_action else {
            return;
        };
        let mut choice = None;
        egui::Window::new("有未保存的修改")
            .id(egui::Id::unique("latchbook_unsaved_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(responsive_dialog_width(ui.ctx(), 360.0));
                ui.label("继续操作前，建议先将修改加密保存。");
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(egui::Button::new("保存并继续").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = Some(1_u8);
                    }
                    if ui.button("放弃修改").clicked() {
                        choice = Some(2);
                    }
                    if ui.button("取消").clicked() {
                        choice = Some(0);
                    }
                });
            });

        match choice {
            Some(1) => self.save(Some(action)),
            Some(2) => {
                self.pending_action = None;
                self.perform_action(action);
            }
            Some(0) => self.pending_action = None,
            _ => {}
        }
    }

    fn render_close_failure_dialog(&mut self, ctx: &egui::Context) {
        if !self.close_failure_dialog {
            return;
        }
        let mut choice = None;
        egui::Window::new("窗口未自动关闭")
            .id(egui::Id::unique("latchbook_close_failure_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(responsive_dialog_width(ui.ctx(), 400.0));
                if let Some(status) = &self.status {
                    ui.colored_label(ERROR, &status.text);
                } else {
                    ui.label("后台操作未完成，窗口暂时保持打开。");
                }
                ui.label(RichText::new("可以重试、继续编辑，或明确放弃修改并退出。").color(MUTED));
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(egui::Button::new("重试保存").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = Some(1_u8);
                    }
                    if ui.button("继续编辑").clicked() {
                        choice = Some(0);
                    }
                    if ui.button("放弃并退出").clicked() {
                        choice = Some(2);
                    }
                });
            });

        match choice {
            Some(1) => {
                self.close_failure_dialog = false;
                self.close_after_save = true;
                self.save(None);
            }
            Some(2) => {
                self.close_failure_dialog = false;
                self.allow_close = true;
            }
            Some(0) => {
                self.close_failure_dialog = false;
                self.signal_shutdown = false;
            }
            _ => {}
        }
    }

    fn render_failed_action_dialog(&mut self, ctx: &egui::Context) {
        let Some(action) = self.failed_action else {
            return;
        };
        let mut choice = None;
        egui::Window::new("操作未能完成")
            .id(egui::Id::unique("latchbook_failed_action_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(responsive_dialog_width(ui.ctx(), 420.0));
                ui.label("保存失败，因此锁定或切换动作没有静默执行。");
                ui.label(RichText::new("继续放弃操作可以保留当前未保存内容。").color(MUTED));
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(egui::Button::new("重试保存").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = Some(1_u8);
                    }
                    if ui.button("继续编辑").clicked() {
                        choice = Some(0);
                    }
                    if ui.button("放弃修改并继续").clicked() {
                        choice = Some(2);
                    }
                });
            });
        match choice {
            Some(1) => {
                self.failed_action = None;
                self.save(Some(action));
            }
            Some(2) => {
                self.failed_action = None;
                self.perform_action(action);
            }
            Some(0) => self.failed_action = None,
            _ => {}
        }
    }

    fn render_rollback_warning_dialog(&mut self, ctx: &egui::Context) {
        let Some(warning) = self.rollback_warning.clone() else {
            return;
        };
        let controls_enabled = self.busy.is_none();
        let acknowledging = self
            .busy
            .as_ref()
            .is_some_and(|job| job.kind == JobKind::AcknowledgeVersion);
        let mut choice = 0_u8;
        egui::Window::new("密码本版本需要确认")
            .id(egui::Id::unique("latchbook_rollback_warning_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(responsive_dialog_width(ui.ctx(), 480.0));
                ui.colored_label(ERROR, warning);
                ui.add_space(10.0);
                ui.label(
                    RichText::new(
                        "如果这是主动恢复的备份，可以在确认来源正确后接受；否则请锁定密码本并检查文件。",
                    )
                    .color(MUTED),
                );
                if acknowledging {
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("正在后台确认当前版本").color(MUTED));
                    });
                }
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            controls_enabled,
                            egui::Button::new("接受当前版本并继续").fill(ACCENT_DARK),
                        )
                        .clicked()
                    {
                        choice = 1;
                    }
                    if ui
                        .add_enabled(controls_enabled, egui::Button::new("锁定密码本"))
                        .clicked()
                    {
                        choice = 2;
                    }
                });
            });

        match choice {
            1 => self.acknowledge_version(),
            2 => {
                if self.screen == Screen::Editor && (self.dirty || self.recovery_conflict) {
                    self.lock_preserving_recovery(
                        "未接受版本异常，密码本已锁定；未保存修改已保留，重新解锁后可恢复",
                    );
                } else {
                    self.lock_current();
                }
                self.status = Some(StatusMessage::info(
                    "未接受版本异常，密码本已锁定；请检查备份和当前文件来源",
                ));
            }
            _ => {}
        }
    }

    fn render_recovery_discard_dialog(&mut self, ctx: &egui::Context) {
        if !self.recovery_discard_confirm || self.recovery_content.is_none() {
            return;
        }
        let mut discard_and_exit = false;
        let mut keep = false;
        egui::Window::new("放弃未保存的恢复内容？")
            .id(egui::Id::unique("latchbook_recovery_discard_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(responsive_dialog_width(ui.ctx(), 440.0));
                ui.colored_label(
                    ERROR,
                    "这份正文来自自动锁定前保存失败的内容，尚未可靠写入密码本。",
                );
                ui.label(
                    RichText::new(
                        "建议取消后输入主密码恢复并保存。放弃将永久清除这份内存副本并退出程序。",
                    )
                    .color(MUTED),
                );
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(egui::Button::new("保留恢复内容").fill(ACCENT_DARK))
                        .clicked()
                    {
                        keep = true;
                    }
                    if ui.button("放弃并退出").clicked() {
                        discard_and_exit = true;
                    }
                });
            });

        if keep {
            self.recovery_discard_confirm = false;
            self.signal_shutdown = false;
        } else if discard_and_exit {
            if let Some(mut recovery) = self.recovery_content.take() {
                recovery.wipe();
            }
            self.recovery_path = None;
            self.recovery_base_version = None;
            self.recovery_conflict = false;
            self.recovery_discard_confirm = false;
            self.signal_shutdown = false;
            self.status = Some(StatusMessage::info("已明确放弃未保存的恢复内容"));
            self.allow_close = true;
        }
    }
}

impl eframe::App for LatchbookApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.run_lifecycle(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.note_activity(&ctx);
        #[cfg(target_os = "android")]
        if let Some((target, text)) = self.ime_controller.poll_input() {
            self.apply_input_bridge_text(target, text);
        }
        self.handle_content_history_shortcuts(&ctx);
        #[cfg(target_os = "android")]
        {
            self.handle_android_back_button(&ctx);
            egui::Panel::top("latchbook_android_status_bar_inset")
                .exact_size(28.0)
                .frame(egui::Frame::default().fill(BACKGROUND))
                .show(ui, |_| {});
            egui::Panel::bottom("latchbook_android_navigation_bar_inset")
                .exact_size(16.0)
                .frame(egui::Frame::default().fill(BACKGROUND))
                .show(ui, |_| {});
        }
        match self.screen {
            Screen::Locked => self.render_locked(ui),
            Screen::Editor => self.render_editor(ui),
        }
        self.handle_shortcuts(&ctx);
        self.render_pending_dialog(&ctx);
        self.render_close_failure_dialog(&ctx);
        self.render_failed_action_dialog(&ctx);
        self.render_rollback_warning_dialog(&ctx);
        self.render_recovery_discard_dialog(&ctx);
        if self.screen != Screen::Locked && self.active_password_field.is_some() {
            self.clear_password_bridge();
        }
        if self.ime_controller.needs_poll() {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        self.content.ensure_locked();
        self.password_input.ensure_locked();
        self.confirmation_input.ensure_locked();
        self.search.ensure_locked();
        if let Some(recovery) = &mut self.recovery_content {
            recovery.ensure_locked();
        }
    }
}

impl Drop for LatchbookApp {
    fn drop(&mut self) {
        self.clear_password_bridge();
        self.content.wipe();
        if let Some(mut recovery) = self.recovery_content.take() {
            recovery.wipe();
        }
        self.password_input.wipe();
        self.confirmation_input.wipe();
        self.search.wipe();
        reset_text_edit_state(&self.ui_ctx, PASSWORD_FIELD_ID, 0);
        reset_text_edit_state(&self.ui_ctx, CONFIRMATION_FIELD_ID, 0);
        reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
        reset_text_edit_state(&self.ui_ctx, SEARCH_FIELD_ID, 0);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn boot_time() -> Duration {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: timestamp points to a valid timespec structure.
    #[cfg(target_os = "linux")]
    let clock = libc::CLOCK_BOOTTIME;
    #[cfg(target_os = "android")]
    let clock = libc::CLOCK_MONOTONIC;
    let result = unsafe { libc::clock_gettime(clock, &mut timestamp) };
    if result == 0 && timestamp.tv_sec >= 0 && timestamp.tv_nsec >= 0 {
        Duration::new(timestamp.tv_sec as u64, timestamp.tv_nsec as u32)
    } else {
        wall_clock()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn boot_time() -> Duration {
    wall_clock()
}

fn responsive_dialog_width(ctx: &egui::Context, preferred: f32) -> f32 {
    (ctx.content_rect().width() - 32.0).clamp(260.0, preferred)
}

fn render_security_badge(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(68.0, 68.0), egui::Sense::hover());
    let center = rect.center();
    let painter = ui.painter();

    painter.circle_filled(center, 32.0, egui::Color32::from_rgb(24, 52, 53));
    painter.circle_stroke(
        center,
        31.0,
        egui::Stroke::new(1.5, ACCENT.gamma_multiply(0.65)),
    );
    painter.rect_stroke(
        egui::Rect::from_min_max(
            center + egui::vec2(-10.0, -13.0),
            center + egui::vec2(10.0, 4.0),
        ),
        egui::CornerRadius::same(10),
        egui::Stroke::new(3.5, ACCENT),
        egui::StrokeKind::Inside,
    );
    painter.rect_filled(
        egui::Rect::from_center_size(center + egui::vec2(0.0, 8.0), egui::vec2(28.0, 21.0)),
        egui::CornerRadius::same(6),
        ACCENT,
    );
    painter.circle_filled(center + egui::vec2(0.0, 6.0), 2.5, BACKGROUND);
    painter.line_segment(
        [
            center + egui::vec2(0.0, 6.0),
            center + egui::vec2(0.0, 12.0),
        ],
        egui::Stroke::new(2.2, BACKGROUND),
    );
}

fn unlock_screen_state(target: &Result<(PathBuf, PathKind), String>) -> (String, egui::Color32) {
    match target {
        Ok((_, PathKind::File)) => ("已有密码本，请输入主密码解锁".to_owned(), SUCCESS),
        Ok((_, PathKind::Missing)) => ("首次使用，将创建加密密码本".to_owned(), ACCENT),
        Ok((_, PathKind::Directory)) => ("密码本存储位置异常，无法继续".to_owned(), ERROR),
        Err(error) => (error.clone(), ERROR),
    }
}

fn render_unlock_state(ui: &mut egui::Ui, state: (String, egui::Color32)) {
    let (text, color) = state;
    let fill = if color == ERROR {
        egui::Color32::from_rgb(49, 27, 31)
    } else if color == SUCCESS {
        egui::Color32::from_rgb(22, 45, 40)
    } else {
        egui::Color32::from_rgb(24, 42, 47)
    };
    egui::Frame::default()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(egui::CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(color, "●");
                ui.label(RichText::new(text).color(color).size(13.0));
            });
        });
}

#[cfg(target_os = "android")]
fn render_secure_password_field(
    ui: &mut egui::Ui,
    text: &str,
    show_password: bool,
    enabled: bool,
    focused: bool,
    hint: &str,
) -> SecurePasswordAction {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let delete_width = 56.0;
        let field_width =
            (ui.available_width() - delete_width - ui.spacing().item_spacing.x).max(120.0);
        let sense = if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        };
        let (rect, response) = ui.allocate_exact_size(egui::vec2(field_width, 46.0), sense);
        let response = response.on_hover_cursor(if enabled {
            egui::CursorIcon::Text
        } else {
            egui::CursorIcon::Default
        });

        let stroke = if focused {
            egui::Stroke::new(1.6, ACCENT)
        } else {
            egui::Stroke::new(1.0, BORDER)
        };
        let painter = ui.painter();
        painter.rect(
            rect,
            egui::CornerRadius::same(10),
            if enabled { EDITOR } else { CARD },
            stroke,
            egui::StrokeKind::Inside,
        );

        let count = text.chars().count();
        let (display, color) = if text.is_empty() {
            (hint.to_owned(), MUTED)
        } else if show_password {
            (
                text.chars()
                    .map(|character| {
                        if character.is_control() {
                            ' '
                        } else {
                            character
                        }
                    })
                    .collect(),
                ui.visuals().text_color(),
            )
        } else {
            let shown = count.min(24);
            let mut masked = "•".repeat(shown);
            if count > shown {
                masked.push('…');
            }
            (masked, ui.visuals().text_color())
        };
        let clip = rect.shrink2(egui::vec2(13.0, 0.0));
        painter.with_clip_rect(clip).text(
            rect.left_center() + egui::vec2(14.0, 0.0),
            egui::Align2::LEFT_CENTER,
            display,
            egui::FontId::proportional(16.0),
            color,
        );

        let delete_enabled = enabled && focused && !text.is_empty();
        let delete_clicked = ui
            .add_enabled(
                delete_enabled,
                egui::Button::new(RichText::new("删除").size(13.0))
                    .min_size(egui::vec2(delete_width, 46.0)),
            )
            .clicked();
        if delete_clicked {
            SecurePasswordAction::Delete
        } else if enabled && response.clicked() {
            SecurePasswordAction::Focus
        } else {
            SecurePasswordAction::None
        }
    })
    .inner
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn window_is_focused_for_lock(input: &egui::RawInput) -> bool {
    let viewport = input.viewport();
    if !input.focused || viewport.minimized == Some(true) || viewport.occluded == Some(true) {
        return false;
    }
    viewport.focused.unwrap_or(true)
}

fn wall_clock() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn merge_warnings(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(first), Some(second)) => Some(format!("{first}；{second}")),
        (Some(warning), None) | (None, Some(warning)) => Some(warning),
        (None, None) => None,
    }
}

fn status_after_lock(mut status: StatusMessage) -> StatusMessage {
    status.text.push_str("；密码本已锁定");
    status
}

fn version_record_warning(
    result: Result<vault::VersionRecordUpdate, anyhow::Error>,
) -> Option<String> {
    match result {
        Ok(update) => update.warning,
        Err(error) => Some(format!("{error:#}")),
    }
}

#[cfg(test)]
fn count_matches(content: &str, query: &str) -> usize {
    search_text_cancellable(content, query, None, || false)
        .map(|outcome| outcome.count)
        .unwrap_or(0)
}

fn search_text_cancellable(
    content: &str,
    query: &str,
    jump: Option<SearchJumpRequest>,
    is_cancelled: impl Fn() -> bool,
) -> Option<SearchOutcome> {
    if query.is_empty() {
        return Some(SearchOutcome {
            count: 0,
            target: None,
        });
    }
    if is_cancelled() {
        return None;
    }
    let ascii = content.is_ascii();
    if ascii && !query.is_ascii() {
        return Some(SearchOutcome {
            count: 0,
            target: None,
        });
    }
    let direction = jump.map(|request| request.direction);
    if ascii {
        let cursor_byte = jump.map(|request| request.cursor_char.min(content.len()));
        return search_ascii_text(
            content.as_bytes(),
            query.as_bytes(),
            cursor_byte,
            direction,
            &is_cancelled,
        );
    }

    let lowered_content = LockedBytes::new(content.to_lowercase().into_bytes());
    let lowered_query = LockedBytes::new(query.to_lowercase().into_bytes());
    if is_cancelled() {
        return None;
    }
    let needle = std::str::from_utf8(lowered_query.as_ref()).unwrap_or_default();
    let haystack = std::str::from_utf8(lowered_content.as_ref()).unwrap_or_default();
    if needle.is_empty() {
        return Some(SearchOutcome {
            count: 0,
            target: None,
        });
    }

    let cursor_byte = match jump {
        Some(request) => Some(lowered_byte_offset_for_original_char(
            content,
            request.cursor_char,
            &is_cancelled,
        )?),
        None => None,
    };

    let mut count = 0;
    let mut offset = 0;
    let mut first = None;
    let mut last = None;
    let mut forward = None;
    let mut backward = None;
    while offset <= haystack.len() {
        if is_cancelled() {
            return None;
        }
        let Some(relative) = haystack[offset..].find(needle) else {
            break;
        };
        let start = offset + relative;
        let end = start + needle.len();
        count += 1;
        let candidate = (start, end, count);
        first.get_or_insert(candidate);
        last = Some(candidate);
        if let (Some(cursor_byte), Some(direction)) = (cursor_byte, direction) {
            match direction {
                SearchDirection::Forward if start >= cursor_byte && forward.is_none() => {
                    forward = Some(candidate);
                }
                SearchDirection::Backward if end <= cursor_byte => {
                    backward = Some(candidate);
                }
                _ => {}
            }
        }
        // Advance past the whole match so counts and navigation are non-overlapping.
        offset = end;
    }

    let chosen = match (direction, cursor_byte) {
        (Some(SearchDirection::Forward), Some(_)) => forward.or(first),
        (Some(SearchDirection::Backward), Some(_)) => backward.or(last),
        _ => None,
    };
    let target = if let Some((start, end, ordinal)) = chosen {
        let range = original_char_range_for_lowered_bytes(content, start, end, &is_cancelled)?;
        Some(SearchTarget { range, ordinal })
    } else {
        None
    };

    Some(SearchOutcome { count, target })
}

fn search_ascii_text(
    content: &[u8],
    query: &[u8],
    cursor_byte: Option<usize>,
    direction: Option<SearchDirection>,
    is_cancelled: &impl Fn() -> bool,
) -> Option<SearchOutcome> {
    let pattern = LockedBytes::new(query.to_ascii_lowercase());
    if pattern.as_ref().is_empty() {
        return Some(SearchOutcome {
            count: 0,
            target: None,
        });
    }

    let mut prefix = vec![0_usize; pattern.as_ref().len()];
    let mut matched = 0_usize;
    for index in 1..pattern.as_ref().len() {
        if is_cancelled() {
            return None;
        }
        while matched > 0 && pattern.as_ref()[index] != pattern.as_ref()[matched] {
            matched = prefix[matched - 1];
        }
        if pattern.as_ref()[index] == pattern.as_ref()[matched] {
            matched += 1;
            prefix[index] = matched;
        }
    }

    let mut count = 0_usize;
    let mut first = None;
    let mut last = None;
    let mut forward = None;
    let mut backward = None;
    let mut matched = 0_usize;
    for (index, byte) in content.iter().enumerate() {
        if index & 0xfff == 0 && is_cancelled() {
            return None;
        }
        let byte = byte.to_ascii_lowercase();
        while matched > 0 && byte != pattern.as_ref()[matched] {
            matched = prefix[matched - 1];
        }
        if byte == pattern.as_ref()[matched] {
            matched += 1;
        }
        if matched == pattern.as_ref().len() {
            let end = index + 1;
            let start = end - pattern.as_ref().len();
            count += 1;
            let candidate = (start, end, count);
            first.get_or_insert(candidate);
            last = Some(candidate);
            if let (Some(cursor_byte), Some(direction)) = (cursor_byte, direction) {
                match direction {
                    SearchDirection::Forward if start >= cursor_byte && forward.is_none() => {
                        forward = Some(candidate);
                    }
                    SearchDirection::Backward if end <= cursor_byte => {
                        backward = Some(candidate);
                    }
                    _ => {}
                }
            }
            matched = 0;
        }
    }

    let chosen = match (direction, cursor_byte) {
        (Some(SearchDirection::Forward), Some(_)) => forward.or(first),
        (Some(SearchDirection::Backward), Some(_)) => backward.or(last),
        _ => None,
    };
    let target = chosen.map(|(start, end, ordinal)| SearchTarget {
        range: SearchCharRange { start, end },
        ordinal,
    });
    Some(SearchOutcome { count, target })
}

fn lowered_byte_offset_for_original_char(
    content: &str,
    cursor_char: usize,
    is_cancelled: &impl Fn() -> bool,
) -> Option<usize> {
    let mut lowered_offset = 0;
    for (index, character) in content.chars().enumerate() {
        if index >= cursor_char {
            return Some(lowered_offset);
        }
        lowered_offset += character.to_lowercase().map(char::len_utf8).sum::<usize>();
        if is_cancelled() {
            return None;
        }
    }
    Some(lowered_offset)
}

fn original_char_range_for_lowered_bytes(
    content: &str,
    lowered_start: usize,
    lowered_end: usize,
    is_cancelled: &impl Fn() -> bool,
) -> Option<SearchCharRange> {
    let mut lowered_offset = 0;
    let mut start_char = None;
    let mut end_char = None;
    for (index, character) in content.chars().enumerate() {
        let next_offset =
            lowered_offset + character.to_lowercase().map(char::len_utf8).sum::<usize>();
        if start_char.is_none() && lowered_start >= lowered_offset && lowered_start < next_offset {
            start_char = Some(index);
        }
        if end_char.is_none() && lowered_end > lowered_offset && lowered_end <= next_offset {
            end_char = Some(index + 1);
        }
        if start_char.is_some() && end_char.is_some() {
            break;
        }
        lowered_offset = next_offset;
        if is_cancelled() {
            return None;
        }
    }
    Some(SearchCharRange {
        start: start_char?,
        end: end_char?,
    })
}

fn truncate_utf8_to_bytes(text: &mut String, maximum: usize) -> bool {
    if text.len() <= maximum {
        return false;
    }
    let boundary = floor_utf8_boundary(text, maximum);
    let mut removed = text.split_off(boundary);
    removed.zeroize();
    true
}

fn push_bounded_history(history: &mut Vec<LockedText>, snapshot: LockedText) {
    push_bounded_history_with_limit(history, snapshot, MAX_CONTENT_UNDO_BYTES);
}

fn push_bounded_history_with_limit(
    history: &mut Vec<LockedText>,
    mut snapshot: LockedText,
    maximum_bytes: usize,
) {
    if snapshot.len() > maximum_bytes {
        snapshot.wipe();
        return;
    }
    while !history.is_empty()
        && (history.len() >= CONTENT_UNDO_DEPTH
            || history
                .iter()
                .map(|entry| entry.len())
                .sum::<usize>()
                .saturating_add(snapshot.len())
                > maximum_bytes)
    {
        let mut oldest = history.remove(0);
        oldest.wipe();
    }
    history.push(snapshot);
}

fn clear_locked_history(history: &mut Vec<LockedText>) {
    for mut snapshot in history.drain(..) {
        snapshot.wipe();
    }
}

fn floor_utf8_boundary(text: &str, maximum: usize) -> usize {
    if maximum >= text.len() {
        return text.len();
    }
    let mut boundary = maximum;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    boundary
}

fn reset_text_edit_state(ctx: &egui::Context, id: &str, undo_depth: usize) {
    type EditState = <egui::TextEdit<'static> as egui::WidgetWithState>::State;
    let mut state = EditState::default();
    let undoer = egui::util::undoer::Undoer::with_settings(egui::util::undoer::Settings {
        max_undos: undo_depth,
        ..Default::default()
    });
    state.set_undoer(undoer);
    egui::TextEdit::store_state(ctx, egui::Id::unique(id), state);
}

fn clear_text_edit_undoer(ctx: &egui::Context, id: &str) {
    let widget_id = egui::Id::unique(id);
    if let Some(mut state) = egui::TextEdit::load_state(ctx, widget_id) {
        let undoer = egui::util::undoer::Undoer::with_settings(egui::util::undoer::Settings {
            max_undos: 0,
            ..Default::default()
        });
        state.set_undoer(undoer);
        state.store(ctx, widget_id);
    }
}

fn configure_egui(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    #[cfg(target_os = "android")]
    {
        fonts.font_data.insert(
            "latchbook_cjk".to_owned(),
            egui::FontData::from_static(include_bytes!(
                "../assets/fonts/DroidSansFallbackFull.ttf"
            ))
            .into(),
        );
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            if let Some(fonts) = fonts.families.get_mut(&family) {
                fonts.insert(0, "latchbook_cjk".to_owned());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    let font_candidates = [
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ];
    #[cfg(not(target_os = "android"))]
    for path in font_candidates {
        let size_ok = fs::metadata(path)
            .map(|metadata| metadata.len() <= 32 * 1024 * 1024)
            .unwrap_or(false);
        if size_ok {
            let Ok(bytes) = fs::read(path) else {
                continue;
            };
            fonts.font_data.insert(
                "latchbook_cjk".to_owned(),
                egui::FontData::from_owned(bytes).into(),
            );
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                if let Some(fonts) = fonts.families.get_mut(&family) {
                    fonts.insert(0, "latchbook_cjk".to_owned());
                }
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|style| {
        style.visuals = egui::Visuals::dark();
        style.visuals.panel_fill = BACKGROUND;
        style.visuals.window_fill = CARD;
        style.visuals.extreme_bg_color = EDITOR;
        style.visuals.faint_bg_color = egui::Color32::from_rgb(31, 37, 48);
        style.visuals.selection.bg_fill = ACCENT.gamma_multiply(0.55);
        style.visuals.hyperlink_color = ACCENT;
        style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(35, 42, 54);
        style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(46, 58, 72);
        style.visuals.widgets.active.bg_fill = ACCENT_DARK;
        style.visuals.window_corner_radius = egui::CornerRadius::same(16);
        style.visuals.menu_corner_radius = egui::CornerRadius::same(12);
        for widget in [
            &mut style.visuals.widgets.noninteractive,
            &mut style.visuals.widgets.inactive,
            &mut style.visuals.widgets.hovered,
            &mut style.visuals.widgets.active,
            &mut style.visuals.widgets.open,
        ] {
            widget.corner_radius = egui::CornerRadius::same(10);
        }
        style.spacing.item_spacing = egui::vec2(11.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 9.0);
        #[cfg(target_os = "android")]
        {
            style.spacing.interact_size.y = 40.0;
        }
        style.text_styles.insert(
            egui::TextStyle::Body,
            egui::FontId::proportional(if cfg!(target_os = "android") {
                16.0
            } else {
                15.0
            }),
        );
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Monospace, egui::FontId::monospace(15.0));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    struct TestDirectory(PathBuf);

    #[cfg(unix)]
    impl TestDirectory {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

            static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = TEST_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "latchbook-gui-test-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    #[cfg(unix)]
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn test_app(path: Option<PathBuf>) -> LatchbookApp {
        LatchbookApp {
            ui_ctx: egui::Context::default(),
            screen: Screen::Locked,
            path,
            password_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            confirmation_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            session_key: None,
            file_version: None,
            content: LockedText::new(String::new()),
            content_undo: Vec::new(),
            content_redo: Vec::new(),
            recovery_content: None,
            recovery_path: None,
            recovery_base_version: None,
            recovery_conflict: false,
            recovery_discard_confirm: false,
            dirty: false,
            content_revision: 0,
            search: LockedText::with_capacity(MAX_SEARCH_BYTES),
            search_cache: None,
            search_snapshot: None,
            search_job: None,
            search_jump_job: None,
            pending_search_target: None,
            search_debounce_since: None,
            show_passwords: false,
            status: None,
            busy: None,
            pending_action: None,
            last_activity_boot: boot_time(),
            focus_lost_since_boot: None,
            allow_close: false,
            close_after_save: false,
            close_failure_dialog: false,
            rollback_warning: None,
            signal_shutdown: false,
            failed_action: None,
            unlock_failures: 0,
            unlock_blocked_until: None,
            ime_controller: ImeController::disabled(),
            active_password_field: None,
        }
    }

    #[test]
    fn search_cache_counts_case_insensitively() {
        let content = "Alpha beta ALPHA";
        assert_eq!(count_matches(content, "alpha"), 2);
        assert_eq!(count_matches(content, ""), 0);
    }

    #[test]
    fn ascii_search_is_non_overlapping() {
        assert_eq!(count_matches("aaaa", "aa"), 2);
        assert_eq!(count_matches("abababa", "aba"), 2);
    }

    #[test]
    fn clearing_password_undo_state_removes_previous_secret() {
        let ctx = egui::Context::default();
        reset_text_edit_state(&ctx, PASSWORD_FIELD_ID, 0);
        let widget_id = egui::Id::unique(PASSWORD_FIELD_ID);

        let mut state = egui::TextEdit::load_state(&ctx, widget_id).unwrap();
        let mut undoer = state.undoer();
        undoer.add_undo(&(Default::default(), "master-password".to_owned()));
        state.set_undoer(undoer);
        egui::TextEdit::store_state(&ctx, widget_id, state);

        clear_text_edit_undoer(&ctx, PASSWORD_FIELD_ID);

        let state = egui::TextEdit::load_state(&ctx, widget_id).unwrap();
        let mut undoer = state.undoer();
        let current = (Default::default(), String::new());
        assert!(undoer.undo(&current).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn secure_keyboard_text_updates_the_selected_password_field() {
        let mut app = test_app(None);
        app.apply_password_bridge_text(PasswordField::Primary, "first-password".to_owned());
        app.apply_password_bridge_text(PasswordField::Confirmation, "second-password".to_owned());

        assert_eq!(app.password_input.as_str(), "first-password");
        assert_eq!(app.confirmation_input.as_str(), "second-password");
    }

    #[cfg(unix)]
    #[test]
    fn secure_keyboard_text_respects_the_password_byte_limit() {
        let mut app = test_app(None);
        app.apply_password_bridge_text(PasswordField::Primary, "a".repeat(2048));

        assert_eq!(app.password_input.len(), MAX_MASTER_PASSWORD_BYTES);
        assert!(app
            .status
            .as_ref()
            .is_some_and(|status| status.text.contains("1024")));
    }

    #[test]
    fn content_undo_history_has_a_small_hard_limit() {
        let mut content = LockedText::new(String::new());
        let mut history = Vec::new();
        for revision in 0..6 {
            let mut buffer = ByteLimitedText::with_undo_history(
                &mut content,
                MAX_EDITOR_CONTENT_BYTES,
                &mut history,
            );
            let index = egui::text::CharIndex(buffer.as_str().chars().count());
            buffer.insert_text(&revision.to_string(), index);
        }

        assert_eq!(history.len(), CONTENT_UNDO_DEPTH);
        assert_eq!(history[0].as_str(), "01");
        assert_eq!(history[3].as_str(), "01234");
    }

    #[test]
    fn content_undo_history_respects_the_total_byte_budget() {
        let mut history = Vec::new();
        push_bounded_history_with_limit(&mut history, LockedText::new("123456".to_owned()), 10);
        push_bounded_history_with_limit(&mut history, LockedText::new("abcd".to_owned()), 10);
        assert_eq!(history.len(), 2);

        push_bounded_history_with_limit(&mut history, LockedText::new("xy".to_owned()), 10);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].as_str(), "abcd");
        assert_eq!(history[1].as_str(), "xy");

        push_bounded_history_with_limit(
            &mut history,
            LockedText::new("oversized!!".to_owned()),
            10,
        );
        assert_eq!(history.len(), 2);
    }

    #[test]
    fn byte_limits_do_not_split_utf8_characters() {
        let mut text = "abc🔐".to_owned();
        assert!(truncate_utf8_to_bytes(&mut text, 5));
        assert_eq!(text, "abc");
        assert!(!truncate_utf8_to_bytes(&mut text, 3));
    }

    #[test]
    fn byte_limited_buffer_rejects_oversize_input_before_storage() {
        let mut text = LockedText::new(String::new());
        let mut buffer = ByteLimitedText::locked(&mut text, 5);

        let inserted = buffer.insert_text("a🔐b", egui::text::CharIndex(0));

        assert_eq!(inserted, 2);
        assert_eq!(buffer.as_str(), "a🔐");
        assert_eq!(buffer.as_str().len(), 5);
        assert!(buffer.truncated);
    }

    #[test]
    fn search_count_can_abort_stale_work() {
        assert_eq!(
            search_text_cancellable("alpha ALPHA", "alpha", None, || true),
            None
        );
        assert_eq!(
            search_text_cancellable("alpha ALPHA", "alpha", None, || false)
                .map(|outcome| outcome.count),
            Some(2)
        );
    }

    #[test]
    fn dropping_a_search_job_waits_for_its_worker_to_release_sensitive_buffers() {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = finished.clone();
        let (sender, receiver) = mpsc::channel();
        let handle = thread::spawn(move || {
            while !worker_cancel.load(Ordering::Acquire) {
                thread::yield_now();
            }
            worker_finished.store(true, Ordering::Release);
        });
        let job = SearchJob {
            receiver,
            revision: 0,
            fingerprint: [0_u8; 32],
            cancel,
            handle: Some(handle),
        };

        drop(job);

        assert!(finished.load(Ordering::Acquire));
        drop(sender);
    }

    #[test]
    fn search_navigation_moves_and_wraps_in_both_directions() {
        let content = "zero Alpha one alpha two ALPHA";
        let jump = |cursor_char, direction| {
            search_text_cancellable(
                content,
                "alpha",
                Some(SearchJumpRequest {
                    cursor_char,
                    direction,
                }),
                || false,
            )
            .unwrap()
            .target
            .unwrap()
        };

        assert_eq!(
            jump(0, SearchDirection::Forward).range,
            SearchCharRange { start: 5, end: 10 }
        );
        assert_eq!(jump(10, SearchDirection::Forward).ordinal, 2);
        assert_eq!(jump(15, SearchDirection::Backward).ordinal, 1);
        assert_eq!(jump(5, SearchDirection::Backward).ordinal, 3);
        assert_eq!(jump(30, SearchDirection::Forward).ordinal, 1);
    }

    #[test]
    fn search_navigation_maps_unicode_matches_back_to_original_characters() {
        let outcome = search_text_cancellable(
            "密码Test 中文 test",
            "TEST",
            Some(SearchJumpRequest {
                cursor_char: 0,
                direction: SearchDirection::Forward,
            }),
            || false,
        )
        .unwrap();
        assert_eq!(
            outcome.target.unwrap().range,
            SearchCharRange { start: 2, end: 6 }
        );

        let expanded = search_text_cancellable(
            "İstanbul",
            "i\u{307}stanbul",
            Some(SearchJumpRequest {
                cursor_char: 0,
                direction: SearchDirection::Forward,
            }),
            || false,
        )
        .unwrap()
        .target
        .unwrap();
        assert_eq!(expanded.range, SearchCharRange { start: 0, end: 8 });
    }

    #[test]
    fn hidden_minimized_or_occluded_windows_are_treated_as_unfocused() {
        let mut input = egui::RawInput::default();
        assert!(window_is_focused_for_lock(&input));

        input.focused = false;
        assert!(!window_is_focused_for_lock(&input));

        input.focused = true;
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .focused = Some(false);
        assert!(!window_is_focused_for_lock(&input));

        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .focused = Some(true);
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .minimized = Some(true);
        assert!(!window_is_focused_for_lock(&input));

        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .minimized = Some(false);
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .occluded = Some(true);
        assert!(!window_is_focused_for_lock(&input));

        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .occluded = Some(false);
        assert!(window_is_focused_for_lock(&input));
    }

    #[test]
    fn version_record_commit_warning_is_preserved() {
        assert_eq!(
            version_record_warning(Ok(vault::VersionRecordUpdate {
                generation: 3,
                warning: Some("durability uncertain".to_owned()),
            })),
            Some("durability uncertain".to_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn acknowledged_version_clears_warning_and_recovery_conflict() {
        let directory = TestDirectory::new();
        let path = directory.0.join("book.pmb");
        let password = b"amber-orbit-cobalt-meadow";
        let (_, file_version) = vault::create_password_book(&path, password).unwrap();
        let mut app = test_app(Some(path.clone()));
        app.file_version = Some(file_version.clone());
        app.rollback_warning = Some("version warning".to_owned());
        app.recovery_conflict = true;
        app.recovery_path = Some(path.clone());
        app.recovery_base_version = Some(file_version.clone());
        app.dirty = true;

        app.handle_job_message(
            JobMessage::VersionAcknowledged {
                path,
                file_version,
                result: Ok(vault::VersionRecordUpdate {
                    generation: 3,
                    warning: None,
                }),
            },
            None,
            Some(JobKind::AcknowledgeVersion),
        );

        assert!(app.rollback_warning.is_none());
        assert!(!app.recovery_conflict);
        assert!(app.recovery_path.is_none());
        assert!(app.recovery_base_version.is_none());
        assert!(app.dirty);
        assert!(app
            .status
            .as_ref()
            .is_some_and(|status| status.text.contains("代数更新为 3")));
    }

    #[test]
    fn persistence_warning_survives_save_and_lock() {
        let status = status_after_lock(StatusMessage::error("durability uncertain"));

        assert!(matches!(status.kind, StatusKind::Error));
        assert!(status.text.contains("durability uncertain"));
        assert!(status.text.contains("密码本已锁定"));
    }

    #[test]
    fn rejects_obvious_weak_master_passwords() {
        assert!(vault::validate_master_password("correct horse battery staple").is_ok());
        assert!(vault::validate_master_password("aaaaaaaaaaaa").is_err());
        assert!(vault::validate_master_password("123456789012").is_err());
        assert!(vault::validate_master_password("abcdefghijkl").is_err());
        assert!(vault::validate_master_password("password-12345").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn recovery_based_on_an_old_version_cannot_overwrite_current_content() {
        let directory = TestDirectory::new();
        let path = directory.0.join("book.pmb");
        let password = b"amber-orbit-cobalt-meadow";
        let (session, old_version) = vault::create_password_book(&path, password).unwrap();
        vault::save_password_book(&path, &session, "current disk content", &old_version).unwrap();
        let (disk_content, latest_session, latest_version) =
            vault::open_password_book(&path, password).unwrap();
        assert_eq!(disk_content.as_str(), "current disk content");

        let mut app = test_app(Some(path.clone()));
        app.recovery_content = Some(LockedText::new("older unsaved draft".to_owned()));
        app.recovery_path = Some(path.clone());
        app.recovery_base_version = Some(old_version);

        app.handle_job_message(
            JobMessage::Unlocked {
                content: disk_content,
                session_key: latest_session,
                file_version: latest_version.clone(),
                path: path.clone(),
                rollback_warning: None,
            },
            None,
            Some(JobKind::Unlock),
        );

        assert!(matches!(app.screen, Screen::Editor));
        assert!(app.dirty);
        assert!(app.recovery_conflict);
        assert_eq!(app.content.as_str(), "older unsaved draft");
        assert!(app.rollback_warning.is_some());

        app.rollback_warning = None;
        app.save(None);
        assert!(app.busy.is_none());
        assert!(app
            .status
            .as_ref()
            .is_some_and(|status| status.text.contains("旧版本")));
        let (reloaded_content, _, reloaded_version) =
            vault::open_password_book(&path, password).unwrap();
        assert_eq!(reloaded_content.as_str(), "current disk content");
        assert_eq!(reloaded_version, latest_version);
    }

    #[cfg(unix)]
    #[test]
    fn version_warning_still_triggers_automatic_lock_with_recovery() {
        let directory = TestDirectory::new();
        let path = directory.0.join("book.pmb");
        let password = b"amber-orbit-cobalt-meadow";
        let (_, file_version) = vault::create_password_book(&path, password).unwrap();

        let mut app = test_app(Some(path));
        app.screen = Screen::Editor;
        app.file_version = Some(file_version.clone());
        app.content = LockedText::new("unsaved draft".to_owned());
        app.dirty = true;
        app.rollback_warning = Some("version warning".to_owned());
        app.last_activity_boot = Duration::ZERO;

        let ctx = egui::Context::default();
        ctx.begin_pass(Default::default());
        app.maybe_idle_lock_at(&ctx, IDLE_LOCK_TIMEOUT + Duration::from_secs(1));
        let mut output = ctx.end_pass();
        output.textures_delta.clear();

        assert!(matches!(app.screen, Screen::Locked));
        assert!(!app.dirty);
        assert_eq!(
            app.recovery_content
                .as_ref()
                .map(|content| content.as_str()),
            Some("unsaved draft")
        );
        assert_eq!(app.recovery_base_version, Some(file_version));
        assert!(app.recovery_path.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_request_does_not_discard_the_only_recovery_copy() {
        let directory = TestDirectory::new();
        let path = directory.0.join("book.pmb");
        let mut app = test_app(Some(path));
        app.recovery_content = Some(LockedText::new("only recovery copy".to_owned()));

        app.request_close(true);

        assert!(!app.allow_close);
        assert!(app.recovery_discard_confirm);
        assert!(app.signal_shutdown);
        assert!(app.recovery_content.is_some());
        assert_eq!(
            app.recovery_content
                .as_ref()
                .map(|content| content.as_str()),
            Some("only recovery copy")
        );
    }
}
