use leptos::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconSize {
    Sm,
    Md,
    Brand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconName {
    Brand,
    Plus,
    Sync,
    Test,
    Pause,
    Play,
    Trash,
    Key,
    Copy,
    Check,
    Close,
    Logout,
    Lock,
    Alert,
    Refresh,
    Chevron,
    ChevronDown,
    ArrowLeft,
    ArrowUp,
    ArrowDown,
    Search,
    Filter,
    Mail,
    Paperclip,
    Download,
    Clock,
    Users,
    Archive,
    Columns,
    History,
    Link,
    External,
    FileText,
    Image,
    Sidebar,
    SidebarRight,
    More,
    Eye,
    EyeOff,
    Upload,
    File,
    Menu,
    Layers,
    User,
    Shield,
    Help,
    ArrowRight,
    Settings,
    Edit,
    Share,
    Sun,
    Moon,
    Monitor,
}

impl IconName {
    const fn stroke_width(self) -> &'static str {
        match self {
            Self::Check => "1.8",
            Self::Plus | Self::Pause | Self::Close | Self::Chevron | Self::ChevronDown => "1.75",
            Self::Mail
            | Self::Paperclip
            | Self::Clock
            | Self::Users
            | Self::Archive
            | Self::Columns
            | Self::History
            | Self::Link
            | Self::FileText
            | Self::Image
            | Self::Sidebar
            | Self::SidebarRight
            | Self::Eye
            | Self::EyeOff
            | Self::Upload
            | Self::File
            | Self::Layers
            | Self::User
            | Self::Shield
            | Self::Help
            | Self::Settings
            | Self::Edit
            | Self::Share
            | Self::Sun
            | Self::Moon
            | Self::Monitor => "1.5",
            _ => "1.6",
        }
    }
}

#[component]
pub fn Icon(name: IconName, #[prop(default = IconSize::Md)] size: IconSize) -> impl IntoView {
    let class_name = match size {
        IconSize::Brand => "brand-mark",
        IconSize::Sm => "icon icon-sm",
        IconSize::Md => "icon",
    };

    if name == IconName::Brand {
        return view! {
            <svg class=class_name viewBox="0 0 64 64" aria-hidden="true">
                <rect width="64" height="64" rx="15" fill="#123D36" />
                <rect
                    x="16"
                    y="14"
                    width="37"
                    height="35"
                    rx="5"
                    fill="#F48B58"
                    transform="rotate(12 34 30)"
                />
                <rect
                    x="12"
                    y="10"
                    width="36"
                    height="37"
                    rx="5"
                    fill="#FFFCED"
                    stroke="#123D36"
                    stroke-width="3"
                    transform="rotate(-9 30 28)"
                />
                <path
                    fill="#FFC452"
                    stroke="#123D36"
                    stroke-width="3"
                    d="M6 26a4 4 0 0 1 4-4h12q2 0 4 2l4 4h24a4 4 0 0 1 4 4l-2 18q-.6 5-6 5H14q-5.4 0-6-5z"
                />
                <path
                    d="M20 36v5m24-5v5"
                    stroke="#123D36"
                    stroke-width="5"
                    stroke-linecap="round"
                />
                <path
                    fill="none"
                    d="M27 43q5 6 10 0"
                    stroke="#123D36"
                    stroke-width="4"
                    stroke-linecap="round"
                />
            </svg>
        }
        .into_any();
    }

    let sw = name.stroke_width();

    let inner = match name {
        IconName::Brand => view! { <g /> }.into_any(),
        IconName::Plus => view! { <path d="M8 3.25v9.5M3.25 8h9.5" /> }.into_any(),
        IconName::Sync | IconName::Refresh => view! {
            <>
                <path d="M13.25 8A5.25 5.25 0 1 1 11.7 4.28L13.5 6" />
                <path d="M13.5 2.75V6h-3.25" />
            </>
        }
        .into_any(),
        IconName::Test => view! { <path d="M2.5 8.25h2.4l1.5-3.5 2.4 6.5 1.7-3h3" /> }.into_any(),
        IconName::Pause => view! { <path d="M5.75 3.5v9M10.25 3.5v9" /> }.into_any(),
        IconName::Play => view! { <path d="M5 3.25 12.25 8 5 12.75z" /> }.into_any(),
        IconName::Trash => view! {
            <path d="M2.75 4.25h10.5M6 4.25V3a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v1.25M4.25 4.25l.65 8.5a1 1 0 0 0 1 .95h4.2a1 1 0 0 0 1-.95l.65-8.5" />
        }
        .into_any(),
        IconName::Key => view! {
            <>
                <circle cx="5.5" cy="9.5" r="3" />
                <path d="M7.75 7.25 13 2m-2.5 2.5 1.75 1.75M12 3l1.5 1.5" />
            </>
        }
        .into_any(),
        IconName::Copy => view! {
            <>
                <rect x="5.5" y="5.5" width="7.75" height="7.75" rx="1.5" />
                <path d="M3.75 10.5h-.5a1.5 1.5 0 0 1-1.5-1.5V3.25a1.5 1.5 0 0 1 1.5-1.5H9a1.5 1.5 0 0 1 1.5 1.5v.5" />
            </>
        }
        .into_any(),
        IconName::Check => view! { <path d="M3.25 8.5 6.5 11.75 12.75 4.5" /> }.into_any(),
        IconName::Close => view! { <path d="M4 4l8 8M12 4l-8 8" /> }.into_any(),
        IconName::Logout => view! {
            <path d="M6.25 2.75H4a1.25 1.25 0 0 0-1.25 1.25v8A1.25 1.25 0 0 0 4 13.25h2.25M10.5 11l3-3-3-3M13.5 8H6.25" />
        }
        .into_any(),
        IconName::Lock => view! {
            <>
                <rect x="3.25" y="7" width="9.5" height="6.5" rx="1.5" />
                <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
            </>
        }
        .into_any(),
        IconName::Alert => view! {
            <>
                <path d="M8 2.25 14 13H2z" />
                <path d="M8 6.25v3M8 11.25h.01" />
            </>
        }
        .into_any(),
        IconName::Chevron => view! { <path d="M6 4.25 9.75 8 6 11.75" /> }.into_any(),
        IconName::ChevronDown => view! { <path d="M4.25 6 8 9.75 11.75 6" /> }.into_any(),
        IconName::ArrowLeft => {
            view! { <path d="M12.75 8H3.5M7.25 4.25 3.5 8l3.75 3.75" /> }.into_any()
        }
        IconName::ArrowUp => {
            view! { <path d="M8 12.75V3.5M4.25 7.25 8 3.5l3.75 3.75" /> }.into_any()
        }
        IconName::ArrowDown => {
            view! { <path d="M8 3.25v9.25M4.25 8.75 8 12.5l3.75-3.75" /> }.into_any()
        }
        IconName::Search => view! {
            <>
                <circle cx="7.25" cy="7.25" r="4.5" />
                <path d="m10.75 10.75 3 3" />
            </>
        }
        .into_any(),
        IconName::Filter => view! { <path d="M2.5 4.25h11M4.5 8h7M6.5 11.75h3" /> }.into_any(),
        IconName::Mail => view! {
            <>
                <rect x="2" y="3.25" width="12" height="9.5" rx="1.5" />
                <path d="m2.75 4.25 5.25 4 5.25-4" />
            </>
        }
        .into_any(),
        IconName::Paperclip => view! {
            <path d="M11.75 4.75 6.5 10a1.5 1.5 0 0 1-2.12-2.12l5.65-5.66a2.75 2.75 0 0 1 3.89 3.89l-5.65 5.66a4 4 0 0 1-5.66-5.66l4.95-4.95" />
        }
        .into_any(),
        IconName::Download => {
            view! { <path d="M8 2.5v7.75M5 7.5 8 10.5l3-3M2.75 12.75h10.5" /> }.into_any()
        }
        IconName::Clock => view! {
            <>
                <circle cx="8" cy="8" r="5.5" />
                <path d="M8 5v3.25l2.25 1.25" />
            </>
        }
        .into_any(),
        IconName::Users => view! {
            <>
                <circle cx="6" cy="5.5" r="2.25" />
                <path d="M2.25 13a3.75 3.75 0 0 1 7.5 0" />
                <circle cx="11.25" cy="6" r="1.75" />
                <path d="M11.25 9.75a3 3 0 0 1 2.75 3.25" />
            </>
        }
        .into_any(),
        IconName::Archive => view! {
            <>
                <rect x="2" y="2.75" width="12" height="3" rx="0.75" />
                <path d="M3.25 5.75v6.5a1 1 0 0 0 1 1h7.5a1 1 0 0 0 1-1v-6.5" />
                <path d="M6.5 8.5h3" />
            </>
        }
        .into_any(),
        IconName::Columns => view! {
            <>
                <rect x="2" y="2.75" width="12" height="10.5" rx="1.5" />
                <path d="M6.5 2.75v10.5" />
            </>
        }
        .into_any(),
        IconName::History => view! {
            <>
                <path d="M3.25 8a4.75 4.75 0 1 0 1.3-3.25L2.75 6.5" />
                <path d="M2.75 3.5v3h3" />
                <path d="M8 5.25v2.9l2 1.1" />
            </>
        }
        .into_any(),
        IconName::Link => view! {
            <>
                <path d="M6.5 9.5 9.5 6.5" />
                <path d="M7.75 4.75 9.25 3.25a2.5 2.5 0 0 1 3.54 3.54l-1.5 1.5" />
                <path d="M8.25 11.25 6.75 12.75a2.5 2.5 0 0 1-3.54-3.54l1.5-1.5" />
            </>
        }
        .into_any(),
        IconName::External => view! {
            <>
                <path d="M9.5 2.75h3.75V6.5M13.25 2.75 7.5 8.5" />
                <path d="M12.25 9.25v3a1 1 0 0 1-1 1h-7.5a1 1 0 0 1-1-1v-7.5a1 1 0 0 1 1-1h3" />
            </>
        }
        .into_any(),
        IconName::FileText => view! {
            <>
                <path d="M4 2.25h5.25L12.75 5.75v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z" />
                <path d="M9 2.25v3.5h3.5M5.5 8.5h5M5.5 11h3.5" />
            </>
        }
        .into_any(),
        IconName::Image => view! {
            <>
                <rect x="2" y="2.75" width="12" height="10.5" rx="1.5" />
                <circle cx="5.75" cy="6.25" r="1" />
                <path d="m13.5 10.5-3.25-3.25L4.5 13" />
            </>
        }
        .into_any(),
        IconName::Sidebar => view! {
            <>
                <rect x="2" y="2.75" width="12" height="10.5" rx="1.5" />
                <path d="M5.75 2.75v10.5" />
            </>
        }
        .into_any(),
        IconName::SidebarRight => view! {
            <>
                <rect x="2" y="2.75" width="12" height="10.5" rx="1.5" />
                <path d="M10.25 2.75v10.5" />
            </>
        }
        .into_any(),
        IconName::More => view! {
            <>
                <circle cx="3.75" cy="8" r="1" fill="currentColor" stroke="none" />
                <circle cx="8" cy="8" r="1" fill="currentColor" stroke="none" />
                <circle cx="12.25" cy="8" r="1" fill="currentColor" stroke="none" />
            </>
        }
        .into_any(),
        IconName::Eye => view! {
            <>
                <path d="M1.75 8s2.25-4 6.25-4 6.25 4 6.25 4-2.25 4-6.25 4-6.25-4-6.25-4z" />
                <circle cx="8" cy="8" r="1.75" />
            </>
        }
        .into_any(),
        IconName::EyeOff => view! {
            <>
                <path d="M2.25 2.25 13.75 13.75" />
                <path d="M6.7 4.2A6.4 6.4 0 0 1 8 4c4 0 6.25 4 6.25 4a11.3 11.3 0 0 1-2.2 2.65" />
                <path d="M9.75 11.75A6.5 6.5 0 0 1 8 12c-4 0-6.25-4-6.25-4a11.4 11.4 0 0 1 2.7-2.95" />
            </>
        }
        .into_any(),
        IconName::Upload => {
            view! { <path d="M8 10.5V2.75M5 5.75 8 2.75l3 3M2.75 12.75h10.5" /> }.into_any()
        }
        IconName::File => view! {
            <>
                <path d="M4 2.25h5.25L12.75 5.75v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z" />
                <path d="M9 2.25v3.5h3.5" />
            </>
        }
        .into_any(),
        IconName::Menu => view! { <path d="M2.5 4.25h11M2.5 8h11M2.5 11.75h11" /> }.into_any(),
        IconName::Layers => view! {
            <>
                <path d="M8 2.25 13.5 5.25 8 8.25 2.5 5.25z" />
                <path d="m2.5 8.25 5.5 3 5.5-3" />
                <path d="m2.5 11.25 5.5 3 5.5-3" />
            </>
        }
        .into_any(),
        IconName::User => view! {
            <>
                <circle cx="8" cy="5.25" r="2.5" />
                <path d="M3.25 13.25a4.75 4.75 0 0 1 9.5 0" />
            </>
        }
        .into_any(),
        IconName::Shield => view! {
            <path d="M8 2 13 4v3.75c0 3.05-2.05 5.15-5 6.25-2.95-1.1-5-3.2-5-6.25V4z" />
        }
        .into_any(),
        IconName::Help => view! {
            <>
                <circle cx="8" cy="8" r="5.75" />
                <path d="M6.25 6.25a1.8 1.8 0 0 1 3.45.7c0 1.05-1.7 1.3-1.7 2.3" />
                <path d="M8 11.5h.01" />
            </>
        }
        .into_any(),
        IconName::ArrowRight => {
            view! { <path d="M3.25 8h9.25M8.75 4.25 12.5 8l-3.75 3.75" /> }.into_any()
        }
        IconName::Settings => view! {
            <>
                <circle cx="8" cy="8" r="2.25" />
                <path d="M12.9 9.7a1.1 1.1 0 0 0 .22 1.21l.04.04a1.33 1.33 0 1 1-1.88 1.88l-.04-.04a1.1 1.1 0 0 0-1.21-.22 1.1 1.1 0 0 0-.67 1.01v.12a1.33 1.33 0 1 1-2.66 0v-.06a1.1 1.1 0 0 0-.72-1.01 1.1 1.1 0 0 0-1.21.22l-.04.04a1.33 1.33 0 1 1-1.88-1.88l.04-.04a1.1 1.1 0 0 0 .22-1.21 1.1 1.1 0 0 0-1.01-.67h-.12a1.33 1.33 0 1 1 0-2.66h.06a1.1 1.1 0 0 0 1.01-.72 1.1 1.1 0 0 0-.22-1.21l-.04-.04a1.33 1.33 0 1 1 1.88-1.88l.04.04a1.1 1.1 0 0 0 1.21.22h.05a1.1 1.1 0 0 0 .67-1.01v-.12a1.33 1.33 0 1 1 2.66 0v.06a1.1 1.1 0 0 0 .67 1.01 1.1 1.1 0 0 0 1.21-.22l.04-.04a1.33 1.33 0 1 1 1.88 1.88l-.04.04a1.1 1.1 0 0 0-.22 1.21v.05a1.1 1.1 0 0 0 1.01.67h.12a1.33 1.33 0 1 1 0 2.66h-.06a1.1 1.1 0 0 0-1.01.67z" />
            </>
        }
        .into_any(),
        IconName::Edit => view! {
            <>
                <path d="M11.25 2.5a1.59 1.59 0 0 1 2.25 2.25L5.75 12.5 2.5 13.5l1-3.25z" />
                <path d="m9.75 4 2.25 2.25" />
            </>
        }
        .into_any(),
        IconName::Share => view! {
            <>
                <circle cx="11.75" cy="3.75" r="1.75" />
                <circle cx="4.25" cy="8" r="1.75" />
                <circle cx="11.75" cy="12.25" r="1.75" />
                <path d="m5.8 7.1 4.4-2.45M5.8 8.9l4.4 2.45" />
            </>
        }
        .into_any(),
        IconName::Sun => view! {
            <>
                <circle cx="8" cy="8" r="2.75" />
                <path d="M8 2v1.5M8 12.5V14M3.76 3.76l1.06 1.06M11.18 11.18l1.06 1.06M2 8h1.5M12.5 8H14M3.76 12.24l1.06-1.06M11.18 4.82l1.06-1.06" />
            </>
        }
        .into_any(),
        IconName::Moon => view! {
            <path d="M13 9.75A5.25 5.25 0 0 1 6.25 3a5.25 5.25 0 1 0 6.75 6.75z" />
        }
        .into_any(),
        IconName::Monitor => view! {
            <>
                <rect x="2" y="2.75" width="12" height="8" rx="1.25" />
                <path d="M5.5 13.25h5M8 10.75v2.5" />
            </>
        }
        .into_any(),
    };

    view! {
        <svg
            class=class_name
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            stroke-width=sw
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            {inner}
        </svg>
    }
    .into_any()
}
