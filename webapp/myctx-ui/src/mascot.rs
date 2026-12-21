use leptos::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MascotScene {
    Empty,
    Search,
    Shared,
    History,
}

#[component]
pub fn FolderMascot(scene: MascotScene) -> impl IntoView {
    let compact = scene == MascotScene::History;
    let main_transform = if compact {
        "translate(73 51)"
    } else {
        "translate(60 49)"
    };

    view! {
        <svg
            class="folder-mascot"
            class:folder-mascot-compact=compact
            viewBox="0 0 120 88"
            width="120"
            height="88"
            fill="none"
            stroke="#123d36"
            stroke-width="3"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            {match scene {
                MascotScene::Shared => view! {
                    <g transform="translate(27 20) rotate(-15) scale(.52)">
                        <path
                            d="M-39 -9Q-40 -15 -33 -15H-17Q-14 -15 -11 -12L-6 -7H33Q40 -7 39 0L36 26Q35 33 28 33H-28Q-35 33 -36 26Z"
                            fill="#94c7e4"
                        />
                        <path d="M-18 6v7M18 6v7" stroke-width="7" />
                        <path d="M-7 16q7 9 14 0" stroke-width="5" />
                    </g>
                    <g transform="translate(93 20) rotate(15) scale(.52)">
                        <path
                            d="M-39 -9Q-40 -15 -33 -15H-17Q-14 -15 -11 -12L-6 -7H33Q40 -7 39 0L36 26Q35 33 28 33H-28Q-35 33 -36 26Z"
                            fill="#f48b58"
                        />
                        <path d="M-18 6v7M18 6v7" stroke-width="7" />
                        <path d="M-7 16q7 9 14 0" stroke-width="5" />
                    </g>
                }.into_any(),
                MascotScene::History => view! {
                    <g transform="translate(41 22) rotate(-9) scale(.9)">
                        <path
                            d="M-39 -9Q-40 -15 -33 -15H-17Q-14 -15 -11 -12L-6 -7H33Q40 -7 39 0L36 26Q35 33 28 33H-28Q-35 33 -36 26Z"
                            fill="#94c7e4"
                        />
                        <path d="M-24 9q6 6 12 0M12 9q6 6 12 0M-5 18q5 4 10 0" stroke-width="5" />
                    </g>
                    <g transform="translate(57 34) rotate(-5)">
                        <path
                            d="M-39 -9Q-40 -15 -33 -15H-17Q-14 -15 -11 -12L-6 -7H33Q40 -7 39 0L36 26Q35 33 28 33H-28Q-35 33 -36 26Z"
                            fill="#f48b58"
                        />
                        <path d="M-24 9q6 6 12 0M12 9q6 6 12 0M-5 18q5 4 10 0" stroke-width="5" />
                    </g>
                }.into_any(),
                MascotScene::Empty => view! {
                    <path d="M27 43V32q0 -5 5 -5h56q5 0 5 5v11" fill="#f48b58" />
                    <g transform="rotate(-8 60 25)">
                        <rect
                            x="34"
                            y="5"
                            width="52"
                            height="39"
                            rx="6"
                            fill="#fffced"
                            stroke-dasharray="4 5"
                        />
                        <path d="M60 13v15m-6 -6 6 6 6 -6" />
                    </g>
                }.into_any(),
                MascotScene::Search => view! {
                    <path d="M27 43V32q0 -5 5 -5h56q5 0 5 5v11" fill="#f48b58" />
                    <rect
                        x="34"
                        y="9"
                        width="52"
                        height="40"
                        rx="6"
                        fill="#fffced"
                        transform="rotate(-9 60 25)"
                    />
                    <path d="M43 21l25 -4M44 28l15 -2" />
                }.into_any(),
            }}
            <g transform=main_transform>
                <path
                    d="M-39 -9Q-40 -15 -33 -15H-17Q-14 -15 -11 -12L-6 -7H33Q40 -7 39 0L36 26Q35 33 28 33H-28Q-35 33 -36 26Z"
                    fill="#ffc452"
                />
                <path d="M-18 6v7M18 6v7" stroke-width="7" />
                {if scene == MascotScene::Search {
                    view! {
                        <circle cx="-3" cy="20" r="3" fill="#123d36" />
                        <path d="M30 19l14 14" stroke-width="10" />
                        <path d="M30 19l14 14" stroke="#ed875d" stroke-width="4" />
                        <circle cx="18" cy="9" r="16" fill="#d7f1fa" />
                        <path d="M18 4v10" stroke-width="9" />
                        <path d="M7 8q0 -4 4 -7" stroke="#fff" />
                    }.into_any()
                } else {
                    view! {
                        <path d="M-7 16q7 9 14 0" stroke-width="5" />
                    }.into_any()
                }}
            </g>
        </svg>
    }
}
