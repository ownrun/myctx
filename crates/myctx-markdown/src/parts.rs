use crate::links::LinkTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineNode {
    Text(String),
    Code(String),
    LineBreak,
    Strong(Vec<InlineNode>),
    Em(Vec<InlineNode>),
    Strike(Vec<InlineNode>),
    Link {
        target: LinkTarget,
        /// Has no other link in it.
        children: Vec<InlineNode>,
    },
    /// The console does not load it. Its address follows it, if it has one.
    Image {
        /// It can be empty.
        name: String,
    },
    /// Where the link before it leads, or the address of an image or of a link that is not allowed.
    /// An assistant reads it, so a person must see it. It is not a part of the text.
    Address {
        shown: String,
        /// How many more characters it has, if it is too long to show.
        left_out: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HeadingLevel {
    H1 = 1,
    H2,
    H3,
    H4,
    H5,
    H6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockNode {
    Heading {
        /// Each one is different. A heading in a list or quote has none.
        id: Option<String>,
        level: HeadingLevel,
        inlines: Vec<InlineNode>,
    },
    Paragraph(Vec<InlineNode>),
    Blockquote(Vec<BlockNode>),
    List {
        /// The first number, if the list has numbers.
        start: Option<u64>,
        items: Vec<Vec<BlockNode>>,
    },
    Code {
        /// All that follows the opening marks, usually a language. It can be empty.
        label: String,
        code: String,
    },
    Hr,
    Table {
        headers: Vec<Vec<InlineNode>>,
        /// A row can have one more cell than the headers, with all that is too much in it.
        rows: Vec<Vec<Vec<InlineNode>>>,
    },
}

/// The text without its formatting and without each [`InlineNode::Address`]. `image` says what to write
/// for the name of an image.
pub fn plain_text(nodes: &[InlineNode], image: fn(&str) -> String) -> String {
    let mut out = String::new();
    nodes.iter().for_each(|node| match node {
        InlineNode::Text(s) | InlineNode::Code(s) => out.push_str(s),
        InlineNode::LineBreak => out.push(' '),
        InlineNode::Strong(children)
        | InlineNode::Em(children)
        | InlineNode::Strike(children)
        | InlineNode::Link { children, .. } => out.push_str(&plain_text(children, image)),
        InlineNode::Image { name } => out.push_str(&image(name)),
        InlineNode::Address { .. } => {}
    });
    out
}
