use std::collections::HashMap;

/// A larger font can be read.
const MAX_HIDDEN_SIZE: f32 = 1.0;
const MAX_HIDDEN_OPACITY: f32 = 0.05;
/// Text so far to the left or above is outside the page.
const OUTSIDE: f32 = -500.0;
/// Two colors with a smaller difference in each channel look the same.
const MAX_COLOR_DIFFERENCE: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Color {
    Known([u8; 3]),
    Clear,
    /// A picture, or a value that we do not read.
    Unknown,
}

/// What the styles of one element say. `None` if they do not mention it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Style {
    display_none: Option<bool>,
    invisible: Option<bool>,
    see_through: Option<bool>,
    tiny: Option<bool>,
    no_height: Option<bool>,
    no_max_height: Option<bool>,
    clips: Option<bool>,
    left_outside: Option<bool>,
    top_outside: Option<bool>,
    indent_outside: Option<bool>,
    margin_outside: Option<bool>,
    color: Option<Color>,
    background: Option<Color>,
    /// It is above the color of the background.
    picture: Option<bool>,
}

/// What a `style` attribute or a rule says. In a browser, each `!important` wins over all others.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Declared {
    normal: Style,
    important: Style,
}

impl Declared {
    fn parse(declarations: &str) -> Self {
        declarations
            .split(';')
            .filter_map(|declaration| declaration.split_once(':'))
            .fold(Self::default(), |mut all, (property, value)| {
                let value = value.to_ascii_lowercase();
                let (value, mark) = value.split_once('!').unwrap_or((&value, ""));
                let style = Style::declared(property.trim(), value.trim());
                if mark.trim() == "important" {
                    all.important = all.important.and(style);
                } else {
                    all.normal = all.normal.and(style);
                }
                all
            })
    }

    /// Both together. What `later` says wins.
    fn and(self, later: Self) -> Self {
        Self {
            normal: self.normal.and(later.normal),
            important: self.important.and(later.important),
        }
    }

    /// Only that the background is not clear, if this says something about it.
    fn only_unclear_background(self) -> Self {
        let style = self.normal.and(self.important);
        let has_background = style.background.is_some() || style.picture.is_some();
        Self {
            important: Style {
                picture: has_background.then_some(true),
                ..Style::default()
            },
            ..Self::default()
        }
    }
}

/// How the text inside an element looks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Look {
    hidden: bool,
    invisible: bool,
    tiny: bool,
    color: Color,
    background: Color,
}

/// Black on white.
impl Default for Look {
    fn default() -> Self {
        Self {
            hidden: false,
            invisible: false,
            tiny: false,
            color: Color::Known([0; 3]),
            background: Color::Known([255; 3]),
        }
    }
}

impl Look {
    pub(crate) fn inside(self, style: Style) -> Self {
        let is = |value: Option<bool>| value == Some(true);
        Self {
            hidden: self.hidden
                || is(style.display_none)
                || is(style.see_through)
                || is(style.left_outside)
                || is(style.top_outside)
                || is(style.indent_outside)
                || is(style.margin_outside)
                || (is(style.clips) && (is(style.no_height) || is(style.no_max_height))),
            invisible: style.invisible.unwrap_or(self.invisible),
            tiny: style.tiny.unwrap_or(self.tiny),
            color: style.color.unwrap_or(self.color),
            background: match style.background {
                _ if is(style.picture) => Color::Unknown,
                None | Some(Color::Clear) => self.background,
                Some(color) => color,
            },
        }
    }

    pub(crate) fn shows(self) -> bool {
        let blends = match (self.color, self.background) {
            (Color::Clear, _) => true,
            (Color::Known(text), Color::Known(page)) => text
                .iter()
                .zip(page)
                .all(|(one, other)| one.abs_diff(other) <= MAX_COLOR_DIFFERENCE),
            _ => false,
        };
        !(self.hidden || self.invisible || self.tiny || blends)
    }
}

impl Style {
    /// From the rules of the page and the attributes of the element. The later ones win, as in a browser.
    pub(crate) fn of<'a>(
        name: &str,
        attributes: impl Iterator<Item = (&'a str, &'a str)>,
        rules: &HashMap<String, Declared>,
    ) -> Self {
        let mut from_rules = rules.get(name).copied().unwrap_or_default();
        let mut old_attributes = Self::default();
        let mut own = Declared::default();
        attributes.for_each(|(attribute, value)| {
            let value = html_escape::decode_html_entities(value);
            match attribute.to_ascii_lowercase().as_str() {
                "hidden" => old_attributes.display_none = Some(true),
                "bgcolor" => old_attributes.background = Some(old_color(&value)),
                "background" => old_attributes.picture = Some(true),
                "color" if name == "font" => old_attributes.color = Some(old_color(&value)),
                "text" if name == "body" => old_attributes.color = Some(old_color(&value)),
                "style" => own = Declared::parse(&without_comments(&value)),
                "id" => {
                    let rule = rules.get(&format!("#{}", value.to_ascii_lowercase()));
                    from_rules = from_rules.and(rule.copied().unwrap_or_default());
                }
                "class" => {
                    from_rules = value
                        .to_ascii_lowercase()
                        .split_ascii_whitespace()
                        .flat_map(|class| [format!(".{class}"), format!("{name}.{class}")])
                        .filter_map(|selector| rules.get(&selector))
                        .fold(from_rules, |all, rule| all.and(*rule));
                }
                _ => {}
            }
        });
        let all = from_rules.and(own);
        old_attributes.and(all.normal).and(all.important)
    }

    fn declared(property: &str, value: &str) -> Self {
        let mut style = Self::default();
        match property.to_ascii_lowercase().as_str() {
            "display" => style.display_none = Some(value == "none"),
            "visibility" => style.invisible = Some(matches!(value, "hidden" | "collapse")),
            "opacity" => {
                let opacity = value.trim_end_matches('%').parse::<f32>();
                style.see_through = opacity.ok().map(|opacity| opacity <= MAX_HIDDEN_OPACITY);
            }
            "font-size" => style.tiny = Some(is_tiny(value)),
            "font" => {
                let size = value
                    .split([' ', '/'])
                    .find(|part| part.starts_with(|c: char| c.is_ascii_digit() || c == '.'));
                style.tiny = size.map(is_tiny);
            }
            "height" => style.no_height = Some(is_tiny(value)),
            "max-height" => style.no_max_height = Some(is_tiny(value)),
            "overflow" | "overflow-y" => style.clips = Some(matches!(value, "hidden" | "clip")),
            "left" => style.left_outside = Some(is_outside(value)),
            "top" => style.top_outside = Some(is_outside(value)),
            "text-indent" => style.indent_outside = Some(is_outside(value)),
            "margin-left" => style.margin_outside = Some(is_outside(value)),
            "color" => style.color = Some(color(value)),
            "background-color" => style.background = Some(color(value)),
            "background" => {
                style.picture = Some(value.contains("url(") || value.contains("gradient("));
                style.background = Some(color(value));
            }
            "background-image" => style.picture = Some(value != "none"),
            _ => {}
        }
        style
    }

    /// Both together. What `later` says wins.
    fn and(self, later: Self) -> Self {
        Self {
            display_none: later.display_none.or(self.display_none),
            invisible: later.invisible.or(self.invisible),
            see_through: later.see_through.or(self.see_through),
            tiny: later.tiny.or(self.tiny),
            no_height: later.no_height.or(self.no_height),
            no_max_height: later.no_max_height.or(self.no_max_height),
            clips: later.clips.or(self.clips),
            left_outside: later.left_outside.or(self.left_outside),
            top_outside: later.top_outside.or(self.top_outside),
            indent_outside: later.indent_outside.or(self.indent_outside),
            margin_outside: later.margin_outside.or(self.margin_outside),
            color: later.color.or(self.color),
            background: later.background.or(self.background),
            picture: later.picture.or(self.picture),
        }
    }
}

/// The rules for one tag, class or ID, such as `p`, `.note`, `p.note` or `#note`. Others would need the whole page, so
/// of them we only remember that the background is not known. Rules for some screens only, such as phones, are left out.
pub(crate) fn rules(css: &str) -> HashMap<String, Declared> {
    let css = without_comments(css);
    let mut rules: HashMap<String, Declared> = HashMap::new();
    blocks(&css)
        .filter(|(selectors, _)| !selectors.contains('@'))
        .for_each(|(selectors, declarations)| {
            let declared = Declared::parse(declarations);
            selectors
                .to_ascii_lowercase()
                .split(',')
                .filter(|selector| !selector.contains(':'))
                .for_each(|selector| {
                    let selector = selector.trim();
                    let last = selector
                        .rsplit(|c: char| c.is_ascii_whitespace() || matches!(c, '>' | '+' | '~'))
                        .next()
                        .unwrap_or_default();
                    let declared = if last == selector && is_simple(selector) {
                        declared
                    } else {
                        declared.only_unclear_background()
                    };
                    let all = rules.entry(last.to_owned()).or_default();
                    *all = all.and(declared);
                });
        });
    rules
}

fn is_simple(selector: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_');
    let marks = selector.chars().filter(|c| matches!(c, '.' | '#')).count();
    marks <= 1
        && selector
            .chars()
            .all(|c| is_name(c) || matches!(c, '.' | '#'))
}

/// What is before and inside each outer pair of braces.
fn blocks(css: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut depth = 0_usize;
    let (mut start, mut inside) = (0, 0);
    css.match_indices(['{', '}'])
        .filter_map(move |(at, brace)| {
            if brace == "{" {
                if depth == 0 {
                    inside = at;
                }
                depth += 1;
                return None;
            }
            let was_open = depth == 1;
            depth = depth.saturating_sub(1);
            if depth > 0 {
                return None;
            }
            // Something like `@import` can be before the selector.
            let block = was_open.then(|| {
                let selectors = css[start..inside].rsplit(';').next().unwrap_or_default();
                (selectors, &css[inside + 1..at])
            });
            start = at + 1;
            block
        })
}

fn without_comments(css: &str) -> String {
    let mut parts = css.split("/*");
    let first = parts.next().unwrap_or_default();
    let after = parts.filter_map(|part| part.split_once("*/").map(|(_, after)| after));
    std::iter::once(first).chain(after).collect()
}

fn is_tiny(size: &str) -> bool {
    pixels(size).is_some_and(|size| size <= MAX_HIDDEN_SIZE)
}

fn is_outside(place: &str) -> bool {
    pixels(place).is_some_and(|place| place <= OUTSIDE)
}

/// About so many pixels. `None` for a unit that we do not know.
fn pixels(length: &str) -> Option<f32> {
    let unit = length
        .find(|c: char| c.is_ascii_alphabetic() || c == '%')
        .unwrap_or(length.len());
    let (number, unit) = length.split_at(unit);
    let number: f32 = number.trim().parse().ok()?;
    match unit.trim() {
        "" | "px" | "pt" => Some(number),
        "em" | "rem" => Some(number * 16.0),
        "%" => Some(number * 0.16),
        _ => None,
    }
}

/// The value of an old attribute, where the `#` can be missing.
fn old_color(value: &str) -> Color {
    let value = value.trim().to_ascii_lowercase();
    hex(&value).unwrap_or_else(|| color(&value))
}

fn color(value: &str) -> Color {
    if let Some(digits) = value.strip_prefix('#') {
        return hex(digits).unwrap_or(Color::Unknown);
    }
    if let Some(numbers) = value
        .strip_prefix("rgba(")
        .or_else(|| value.strip_prefix("rgb("))
    {
        return rgb(numbers.trim_end_matches(')')).unwrap_or(Color::Unknown);
    }
    match value {
        "transparent" => Color::Clear,
        "black" => Color::Known([0; 3]),
        // All of these look like white.
        "white" | "snow" | "ivory" | "ghostwhite" | "floralwhite" | "mintcream" | "azure"
        | "whitesmoke" => Color::Known([255; 3]),
        _ => Color::Unknown,
    }
}

fn hex(digits: &str) -> Option<Color> {
    let digits: Vec<u8> = digits
        .chars()
        .map(|digit| {
            digit
                .to_digit(16)
                .and_then(|digit| u8::try_from(digit).ok())
        })
        .collect::<Option<_>>()?;
    let channels: Vec<u8> = match digits.len() {
        3 | 4 => digits.iter().map(|digit| digit * 17).collect(),
        6 | 8 => digits
            .chunks(2)
            .map(|pair| pair[0] * 16 + pair[1])
            .collect(),
        _ => return None,
    };
    match channels[..] {
        [.., 0] if channels.len() == 4 => Some(Color::Clear),
        [red, green, blue, ..] => Some(Color::Known([red, green, blue])),
        _ => None,
    }
}

fn rgb(numbers: &str) -> Option<Color> {
    let parts: Vec<&str> = numbers
        .split([',', ' ', '/'])
        .filter(|part| !part.is_empty())
        .collect();
    let alpha = parts.get(3).map(|alpha| alpha.trim_end_matches('%'));
    if alpha.is_some_and(|alpha| {
        alpha
            .parse::<f32>()
            .is_ok_and(|alpha| alpha <= MAX_HIDDEN_OPACITY)
    }) {
        return Some(Color::Clear);
    }
    match parts[..] {
        [red, green, blue, ..] => Some(Color::Known([
            red.parse().ok()?,
            green.parse().ok()?,
            blue.parse().ok()?,
        ])),
        _ => None,
    }
}
