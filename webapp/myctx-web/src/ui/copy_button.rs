use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::prelude::*;

use crate::ui::hooks::{AliveGuard, GenCounter, TimerSlot};
use crate::ui::icon::{Icon, IconName, IconSize};

pub const DEFAULT_COPY_FEEDBACK: Duration = Duration::from_millis(1500);

/// Single-target timed clipboard copy feedback hook (clears after `DEFAULT_COPY_FEEDBACK`).
#[derive(Clone, Copy)]
pub struct CopyFeedback {
    copied: ReadSignal<bool>,
    set_copied: WriteSignal<bool>,
    alive: AliveGuard,
    gen_counter: GenCounter,
    timer: TimerSlot,
}

impl CopyFeedback {
    pub fn new() -> Self {
        let (copied, set_copied) = signal(false);
        Self {
            copied,
            set_copied,
            alive: AliveGuard::new(),
            gen_counter: GenCounter::new(),
            timer: TimerSlot::new(),
        }
    }

    pub fn is_copied(self) -> bool {
        self.copied.get()
    }

    pub fn signal(self) -> ReadSignal<bool> {
        self.copied
    }

    pub fn mark_copied(self) {
        let _ = self.set_copied.try_set(true);
        let set_copied = self.set_copied;
        self.timer.schedule(DEFAULT_COPY_FEEDBACK, move || {
            let _ = set_copied.try_set(false);
        });
    }

    pub fn reset(self) {
        self.gen_counter.bump();
        self.timer.clear();
        let _ = self.set_copied.try_set(false);
    }

    pub fn copy(self, text: &str, on_error: impl FnOnce() + 'static) {
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((my_gen, gen_arc)) = self.gen_counter.next_token() else {
            return;
        };
        let Some(window) = web_sys::window() else {
            on_error();
            return;
        };
        crate::ui::copy_to_clipboard(window.navigator().clipboard().write_text(text), move |ok| {
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != my_gen {
                return;
            }
            if ok {
                self.mark_copied();
            } else {
                on_error();
            }
        });
    }
}

impl Default for CopyFeedback {
    fn default() -> Self {
        Self::new()
    }
}

/// Keyed timed clipboard copy feedback hook (tracks which item/field key was most recently copied).
#[derive(Clone, Copy)]
pub struct KeyedCopyFeedback {
    copied_key: ReadSignal<Option<String>>,
    set_copied_key: WriteSignal<Option<String>>,
    alive: AliveGuard,
    gen_counter: GenCounter,
    timer: TimerSlot,
}

impl KeyedCopyFeedback {
    pub fn new() -> Self {
        let (copied_key, set_copied_key) = signal(Option::<String>::None);
        Self {
            copied_key,
            set_copied_key,
            alive: AliveGuard::new(),
            gen_counter: GenCounter::new(),
            timer: TimerSlot::new(),
        }
    }

    pub fn is_copied(self, key: &str) -> bool {
        self.copied_key.with(|k| k.as_deref() == Some(key))
    }

    pub fn reset(self) {
        self.gen_counter.bump();
        self.timer.clear();
        let _ = self.set_copied_key.try_set(None);
    }

    pub fn copy(self, key: String, text: &str, on_error: impl FnOnce() + 'static) {
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((my_gen, gen_arc)) = self.gen_counter.next_token() else {
            return;
        };
        let Some(window) = web_sys::window() else {
            on_error();
            return;
        };
        let set_copied_key = self.set_copied_key;
        let timer = self.timer;
        crate::ui::copy_to_clipboard(window.navigator().clipboard().write_text(text), move |ok| {
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != my_gen {
                return;
            }
            if ok {
                let _ = set_copied_key.try_set(Some(key));
                timer.schedule(DEFAULT_COPY_FEEDBACK, move || {
                    let _ = set_copied_key.try_set(None);
                });
            } else {
                on_error();
            }
        });
    }
}

impl Default for KeyedCopyFeedback {
    fn default() -> Self {
        Self::new()
    }
}

/// Button that displays a Copy icon/label and flips to Check/"Copied" while `copied` is true.
#[component]
pub fn CopyButton(
    #[prop(into)] copied: Signal<bool>,
    #[prop(optional, default = "btn btn-sm")] class: &'static str,
    #[prop(optional, default = "btn-active-subtle")] copied_class: &'static str,
    #[prop(optional, default = IconName::Copy)] icon: IconName,
    #[prop(optional, default = "Copy")] label: &'static str,
    #[prop(optional, default = "Copied")] copied_label: &'static str,
    #[prop(optional)] icon_only: bool,
    #[prop(optional, into)] aria_label: Option<String>,
    #[prop(optional, into)] title: Option<String>,
    on_click: Callback<()>,
) -> impl IntoView {
    let resolved_aria = move || {
        aria_label.clone().or_else(|| {
            icon_only.then(|| if copied.get() { copied_label } else { label }.to_string())
        })
    };
    let resolved_title = move || {
        title.clone().or_else(|| {
            icon_only.then(|| if copied.get() { copied_label } else { label }.to_string())
        })
    };

    view! {
        <button
            type="button"
            class=move || {
                if copied.get() && !copied_class.is_empty() {
                    format!("{class} {copied_class}")
                } else {
                    class.to_string()
                }
            }
            aria-label=resolved_aria
            title=resolved_title
            on:click=move |_| {
                let _ = on_click.try_run(());
            }
        >
            {move || {
                if copied.get() {
                    view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                } else {
                    view! { <Icon name=icon size=IconSize::Sm /> }.into_any()
                }
            }}
            {(!icon_only).then(|| view! {
                <span>{move || if copied.get() { copied_label } else { label }}</span>
            })}
        </button>
    }
}
