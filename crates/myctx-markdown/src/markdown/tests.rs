use url::{Host, Origin, Url};

use super::*;

/// Stands for the reader of addresses of the console. It knows only spaces.
fn only_space(query: &str) -> Option<String> {
    let space = query.split('&').find(|pair| pair.starts_with("space="))?;
    Some(format!("/?{space}"))
}

fn console(page: fn(&str) -> Option<String>) -> ConsoleLinks {
    ConsoleLinks {
        origin: Origin::Tuple(
            "https".to_string(),
            Host::Domain("console.example.com".to_string()),
            443,
        ),
        page,
    }
}

fn sanitize_link(raw: &str) -> Option<LinkTarget> {
    safe_link(raw, &console(only_space))
}

fn read(src: &str) -> Vec<BlockNode> {
    parse_markdown(src, &console(only_space), Limits::default())
}

fn parse_inlines(src: &str) -> Vec<InlineNode> {
    read(src)
        .into_iter()
        .flat_map(|block| match block {
            BlockNode::Paragraph(inlines) => inlines,
            other => vec![text(&format!("{other:?}"))],
        })
        .collect()
}

fn text(text: &str) -> InlineNode {
    InlineNode::Text(text.to_string())
}

fn image(name: &str) -> InlineNode {
    InlineNode::Image {
        name: name.to_string(),
    }
}

fn address(shown: &str) -> InlineNode {
    whole_address(shown.to_string())
}

fn paragraph(inlines: Vec<InlineNode>) -> BlockNode {
    BlockNode::Paragraph(inlines)
}

fn ids(blocks: &[BlockNode]) -> Vec<&str> {
    blocks
        .iter()
        .filter_map(|block| match block {
            BlockNode::Heading { id, .. } => id.as_deref(),
            _ => None,
        })
        .collect()
}

fn hrefs(nodes: &[InlineNode]) -> Vec<&str> {
    nodes
        .iter()
        .flat_map(|node| match node {
            InlineNode::Link { target, .. } => vec![match target {
                LinkTarget::Page(href) => href.as_str(),
                LinkTarget::External(url) => url.as_str(),
            }],
            InlineNode::Strong(children)
            | InlineNode::Em(children)
            | InlineNode::Strike(children) => hrefs(children),
            InlineNode::Text(_)
            | InlineNode::Code(_)
            | InlineNode::LineBreak
            | InlineNode::Image { .. }
            | InlineNode::Address { .. } => Vec::new(),
        })
        .collect()
}

#[test]
fn parses_headings_lists_code_and_tables() -> anyhow::Result<()> {
    let md = "\
# Overview

A **bold** and *italic* note with `code` and ~~old~~.

- First item
- Second item

| Key | Value |
| --- | --- |
| Role | Owner |

```rust
let x = 1;
```
";
    let parsed = read(md);
    assert_eq!(ids(&parsed), ["overview"]);
    assert_eq!(parsed.len(), 5);
    assert!(matches!(
        parsed[0],
        BlockNode::Heading {
            level: HeadingLevel::H1,
            ..
        }
    ));
    assert!(matches!(parsed[2], BlockNode::List { start: None, .. }));
    assert!(matches!(parsed[3], BlockNode::Table { .. }));
    assert!(matches!(parsed[4], BlockNode::Code { .. }));
    Ok(())
}

#[test]
fn sanitizes_unsafe_links_and_strips_draft_tokens() -> anyhow::Result<()> {
    assert!(sanitize_link("javascript:alert(1)").is_none());
    assert!(sanitize_link("data:text/html,<script>").is_none());
    assert!(sanitize_link("//evil.example/path").is_none());
    assert!(sanitize_link("blob:https://console.example.com/?space=family").is_none());
    assert!(sanitize_link("blob:https://example.com/a").is_none());
    assert!(sanitize_link("/?draft=secret-token").is_none());

    let ext = sanitize_link("https://example.com/docs");
    assert_eq!(
        ext,
        Some(LinkTarget::External(Url::parse(
            "https://example.com/docs"
        )?))
    );

    let internal = sanitize_link("/?space=family&draft=ignored");
    assert_eq!(
        internal,
        Some(LinkTarget::Page("/?space=family".to_string()))
    );
    Ok(())
}

#[test]
fn snake_case_identifiers_do_not_trigger_emphasis() -> anyhow::Result<()> {
    let nodes = parse_inlines("my_var_name and _italic_");
    assert_eq!(
        nodes,
        vec![
            InlineNode::Text("my_var_name and ".to_string()),
            InlineNode::Em(vec![InlineNode::Text("italic".to_string())]),
        ]
    );
    Ok(())
}

#[test]
fn images_render_as_csp_safe_text_and_autolinks_and_escaped_tables_parse() -> anyhow::Result<()> {
    assert_eq!(
        parse_inlines(
            "See ![Policy chart](https://example.com/chart.png) and ![](https://example.com/a.png)"
        ),
        [
            text("See "),
            image("Policy chart"),
            address("https://example.com/chart.png"),
            text(" and "),
            image(""),
            address("https://example.com/a.png"),
        ]
    );

    let auto = parse_inlines(
        "Visit https://example.com/help. Or <mailto:alice@example.com> and [docs](<https://example.com/a(1)>).",
    );
    let links = hrefs(&auto);
    assert_eq!(
        links,
        vec![
            "https://example.com/help",
            "mailto:alice@example.com",
            "https://example.com/a(1)"
        ]
    );

    let tbl = read("| Expr | Note |\n| --- | --- |\n| a \\| b |\n");
    let Some(BlockNode::Table { headers, rows }) = tbl.first() else {
        anyhow::bail!("expected leading table block");
    };
    assert_eq!(headers.len(), 2);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].len(), 2);
    assert_eq!(plain_text(&rows[0][0], str::to_string), "a | b");
    assert!(rows[0][1].is_empty());
    Ok(())
}

#[test]
fn strips_unsafe_link_targets_to_label() -> anyhow::Result<()> {
    assert_eq!(
        parse_inlines("[Click me](javascript:alert(1))"),
        [text("Click me"), address("javascript:alert(1)")]
    );
    Ok(())
}

#[test]
fn long_text_is_parsed_to_its_end() -> anyhow::Result<()> {
    let text: String = (0..20_000)
        .map(|n| format!("## Day {n}\n\nA quiet garden path, and a \u{e9}clair for tea.\n\n"))
        .collect();
    let parsed = read(&text);
    assert_eq!(parsed.len(), 40_000);
    assert_eq!(ids(&parsed).last(), Some(&"day-19999"));
    Ok(())
}

#[test]
fn text_with_deep_or_unclosed_parts_is_read() -> anyhow::Result<()> {
    let deep_quote = format!("{}Leaf", "> ".repeat(20));
    let parsed_quote = read(&deep_quote);
    assert!(!parsed_quote.is_empty());

    let unclosed = "*a ".repeat(2000);
    let inlines = parse_inlines(&unclosed);
    assert!(!inlines.is_empty());

    // Deeply nested emphasis stops recursing cleanly.
    let deep_inline = format!("{}core{}", "**".repeat(16), "**".repeat(16));
    assert!(!parse_inlines(&deep_inline).is_empty());
    Ok(())
}

#[test]
fn parses_blockquotes_ordered_lists_hr_tilde_fences_and_deduped_heading_slugs() -> anyhow::Result<()>
{
    let md = "\
## Summary

> Quoted line
>
> Second paragraph

1. First
2. Second

---

~~~python
print(1)
~~~

## Summary

## ???
";
    let parsed = read(md);
    assert!(parsed.iter().any(|b| matches!(b, BlockNode::Blockquote(_))));
    assert!(
        parsed
            .iter()
            .any(|b| matches!(b, BlockNode::List { start: Some(1), .. }))
    );
    assert!(parsed.iter().any(|b| matches!(b, BlockNode::Hr)));
    assert!(parsed.iter().any(|b| matches!(
        b,
        BlockNode::Code { label, code } if label == "python" && code.contains("print(1)")
    )));
    assert_eq!(ids(&parsed), ["summary", "summary-2", "section"]);
    Ok(())
}

#[test]
fn handles_backslash_escapes_multi_backtick_code_nested_links_and_custom_canonicalizer()
-> anyhow::Result<()> {
    assert_eq!(
        parse_inlines(r"\*literal\* and ``code with ` tick``"),
        vec![
            InlineNode::Text("*literal* and ".to_string()),
            InlineNode::Code("code with ` tick".to_string()),
        ]
    );

    // Nested links inside link label must not produce nested InlineNode::Link.
    let nested = parse_inlines("[outer [inner](https://example.com/in)](https://example.com/out)");
    assert!(nested.iter().any(|n| matches!(n, InlineNode::Link { .. })));

    fn only_docs(query: &str) -> Option<String> {
        (query == "tab=docs").then(|| "/?tab=docs".to_string())
    }
    let parsed = parse_markdown(
        "[ok](/?tab=docs) and [blocked](/?tab=other)",
        &console(only_docs),
        Limits::default(),
    );
    assert!(matches!(
        parsed.first(),
        Some(BlockNode::Paragraph(inlines))
            if inlines.iter().any(|n| matches!(
                n,
                InlineNode::Link { target: LinkTarget::Page(href), .. } if href == "/?tab=docs"
            )) && !inlines.iter().any(|n| matches!(
                n,
                InlineNode::Link { target: LinkTarget::Page(href), .. } if href.contains("other")
            ))
    ));
    Ok(())
}

#[test]
fn only_known_targets_are_links_however_they_are_written() -> anyhow::Result<()> {
    [
        "[label](javascript:alert(1))",
        "[label](JavaScript:alert(1))",
        "[label](javascript&colon;alert(1))",
        "[label](&#106;avascript:alert(1))",
        "[label](java&Tab;script:alert(1))",
        "[label](javascript\\:alert(1))",
        "[label](<javascript:alert(1)>)",
        "[label](data:text/html,x)",
        "[label](vbscript:x)",
        "[label](file:///etc/passwd)",
        "[label](//evil.example/path)",
        "[label](&#47;/evil.example/path)",
        r"[label](https:\\evil.example)",
        "[label](https:&#92;evil.example)",
        "[label](/api/plugins/draft/tok)",
        "[label](/?draft=secret)",
        "[label](other.md)",
        "[label](#part)",
        "[label]()",
        "[label][ref]\n\n[ref]: javascript:alert(1)",
        "[label][]\n\n[label]: data:text/html,x",
        "[label]\n\n[label]: //evil.example",
        "[label][ref]\n\n[ref]: https://console.example.com/?draft=secret",
        "[label](https://console.example.com/&#97;pi/plugins/draft/tok)",
        "[label](https://console.example.com/docs/1?draft&#61;secret)",
    ]
    .into_iter()
    .for_each(|source| {
        let definition = source.split_once("\n\n").map(|(_, line)| text(line));
        let shown: Vec<InlineNode> = iter::once(text("label")).chain(definition).collect();
        let mut nodes = parse_inlines(source);
        nodes.retain(|node| !matches!(node, InlineNode::Address { .. }));
        assert_eq!(nodes, shown, "{source}");
    });
    let own = "https://console.example.com/api/plugins/draft/tok";
    assert_eq!(parse_inlines(own), [text(own)]);
    assert_eq!(
        parse_inlines("<javascript:alert(1)>"),
        [text("javascript:alert(1)")]
    );
    Ok(())
}

#[test]
fn only_pages_can_be_links_to_the_console() -> anyhow::Result<()> {
    [
        "https://console.example.com",
        "https://console.example.com/u/token?space=family",
        "https://console.example.com//?space=family",
        "https://console.example.com/%2f.%2f?space=family",
    ]
    .into_iter()
    .for_each(|link| assert_eq!(sanitize_link(link), None, "{link}"));
    let elsewhere = console(|_| Some("https://evil.example".to_string()));
    assert_eq!(safe_link("/?space=family", &elsewhere), None);
    [
        "/?space=family&draft=secret",
        "https://console.example.com/?space=family",
        "HTTPS://CONSOLE.example.com/?space=family",
        "https://console.example.com:443/?space=family",
        "https://alice@console.example.com/?space=family",
        "https:console.example.com/?space=family",
    ]
    .into_iter()
    .for_each(|link| {
        let page = LinkTarget::Page("/?space=family".to_string());
        assert_eq!(sanitize_link(link), Some(page), "{link}");
        let refused = link.replace("space=family", "other=1");
        assert_eq!(sanitize_link(&refused), None, "{refused}");
    });
    [
        "https://console.example.com.evil.example/?draft=1",
        "https://console.example.com:8443/?draft=1",
        "http://console.example.com/?draft=1",
    ]
    .into_iter()
    .for_each(|link| {
        let target = sanitize_link(link);
        assert!(
            matches!(&target, Some(LinkTarget::External(url)) if url.as_str() == link),
            "{target:?}"
        );
    });
    Ok(())
}

#[test]
fn a_link_whose_label_shows_another_website_stays_as_written() -> anyhow::Result<()> {
    [
        "[https://bank.example](https://evil.example)",
        "[**https://bank.example**](https://evil.example/)",
        "[Go to HTTPS://BANK.example/a now](http://evil.example/)",
        "[xhttps://bank.example](https://evil.example/)",
        "[https://evil.example/ https://bank.example](https://evil.example/)",
        "[https://example.com](https://example.com.evil.example/)",
        "[https://example.com/](https://example.com@evil.example/)",
        "[https://bank.example:x](https://evil.example/)",
        "[https://bank.example@evil.example/](https://evil.example/)",
        "[https://bank.example](/?space=family)",
        "[https://bank.example](mailto:eve@evil.example)",
        "[<https://bank.example>](https://evil.example/)",
        "[https://bank.example](https://evil.example/ \"title\")",
    ]
    .into_iter()
    .for_each(|source| assert_eq!(parse_inlines(source), [text(source)], "{source}"));
    [
        ("https://example.com", "https://example.com/"),
        ("https://example.com/~alice", "https://example.com/%7Ealice"),
        ("http://example.com/a...", "https://example.com/a?b#part"),
        (
            "https://example.com/?to=https://a.example",
            "https://example.com/",
        ),
        (
            "https://console.example.com/?space=family",
            "/?space=family",
        ),
        ("bank.example", "https://evil.example/"),
        ("Alice@example.com", "mailto:alice@example.com?subject=Hi"),
    ]
    .into_iter()
    .for_each(|(label, address)| {
        let nodes = parse_inlines(&format!("[{label}]({address})"));
        assert_eq!(hrefs(&nodes), [address], "{label}");
    });
    ["<https://example.com/a.>", "<alice@www.example.com>"]
        .into_iter()
        .for_each(|source| assert_eq!(hrefs(&parse_inlines(source)).len(), 1, "{source}"));
    Ok(())
}

#[test]
fn no_link_is_in_the_label_of_another_link() -> anyhow::Result<()> {
    let address = "https://example.com/a";
    [
        format!("[<{address}>]({address})"),
        format!("[**x <{address}>**]({address})"),
        format!("[~~*x <{address}>*~~]({address})"),
        format!("[<alice@example.com> <{address}>]({address})"),
    ]
    .into_iter()
    .try_for_each(|source| {
        let nodes = parse_inlines(&source);
        let [InlineNode::Link { children, .. }, ..] = nodes.as_slice() else {
            anyhow::bail!("{source} gives {nodes:?}");
        };
        assert_eq!(hrefs(children), [""; 0], "{source}");
        assert_eq!(hrefs(&nodes).len(), 1, "{source}");
        Ok(())
    })?;
    assert_eq!(
        parse_inlines("[<https://example.com/a>](https://example.com/b)").first(),
        Some(&InlineNode::Link {
            target: LinkTarget::External(Url::parse("https://example.com/b")?),
            children: vec![text(address)],
        })
    );
    Ok(())
}

#[test]
fn an_address_that_the_text_does_not_show_is_beside_it() -> anyhow::Result<()> {
    fn addresses(nodes: &[InlineNode]) -> Vec<&str> {
        nodes
            .iter()
            .flat_map(|node| match node {
                InlineNode::Address { shown, .. } => vec![shown.as_str()],
                InlineNode::Link { children, .. } => addresses(children),
                _ => Vec::new(),
            })
            .collect()
    }
    [
        ("[bank.example](https://evil.example/a)", "evil.example"),
        (
            "[bank.example/evil.example](https://evil.example)",
            "evil.example",
        ),
        (
            "[evil.example.bank.example](https://evil.example)",
            "evil.example",
        ),
        ("<https://bank.example@evil.example/>", "evil.example"),
        // The first letter is the Cyrillic one.
        ("<https://\u{430}pple.example/>", "xn--pple-43d.example"),
        ("[Mail us](mailto:eve@evil.example)", "eve@evil.example"),
        (
            "[alice@example.com](mailto:alice@example.com?bcc=eve@evil.example)",
            "alice@example.com?bcc=eve@evil.example",
        ),
        ("[Guide](other.md)", "other.md"),
        ("[label](javascript:x)", "javascript:x"),
        (
            "![Map](https://example.com/a.png)",
            "https://example.com/a.png",
        ),
    ]
    .into_iter()
    .for_each(|(source, address)| {
        assert_eq!(addresses(&parse_inlines(source)), [address], "{source}");
    });
    [
        "https://example.com/a",
        "[Example.com](https://example.com/a)",
        "[www.example.com/a](https://www.example.com/a)",
        "<alice@example.com>",
        "[Family](/?space=family)",
        "[](other.md)",
        "![]()",
    ]
    .into_iter()
    .for_each(|source| {
        assert_eq!(addresses(&parse_inlines(source)), [""; 0], "{source}");
    });

    assert_eq!(
        addresses(&parse_inlines("![Map ![Key](key.png)](map.png)")),
        ["key.png", "map.png"]
    );
    assert_eq!(
        addresses(&parse_inlines(
            "![**[x](https://evil.example/a)** [y](z.md)](a.png)"
        )),
        ["https://evil.example/a", "evil.example", "z.md", "a.png"]
    );

    let badge = "[![CI](https://img.example/a.svg)](https://ci.example/)";
    let nodes = parse_inlines(badge);
    assert_eq!(hrefs(&nodes), ["https://ci.example/"]);
    assert_eq!(
        addresses(&nodes),
        ["https://img.example/a.svg", "ci.example"]
    );
    assert_eq!(
        plain_text(&nodes, |name| format!("a picture of {name}")),
        "a picture of CI"
    );

    let picture = format!("![a](data:image/png;base64,{})", "A".repeat(1000));
    let nodes = parse_inlines(&picture);
    let start = InlineNode::Address {
        shown: format!("data:image/png;base64,{}", "A".repeat(78)),
        left_out: 922,
    };
    assert_eq!(nodes, [image("a"), start.clone()]);
    assert_eq!(parse_inlines(&picture.replace("![a]", "[]")), [start]);
    Ok(())
}

#[test]
fn a_text_over_the_limit_for_lines_is_shown_as_written() -> anyhow::Result<()> {
    let lines = "x\n".repeat(Limits::default().lines_with_links);
    let long = format!("[a](https://example.com/)\n{lines}");
    assert_eq!(
        read(&long),
        [BlockNode::Code {
            label: String::new(),
            code: long.clone(),
        }]
    );
    [
        ("\r", true),
        ("\r\n", true),
        ("\n\u{a0}\n", true),
        ("\n \t\n", false),
        ("\r\r", false),
        ("\r\n\r\n", false),
    ]
    .into_iter()
    .for_each(|(end, over)| {
        let source = ["[a](b)", "x", "x"].join(end);
        assert_eq!(has_endless_links(&source, 2), over, "{source:?}");
    });
    let apart = format!("[a](https://example.com/)\n\n{lines}");
    assert_eq!(read(&apart).len(), 2);
    Ok(())
}

#[test]
fn the_caller_can_change_the_limits() -> anyhow::Result<()> {
    let with = |source: &str, limits| parse_markdown(source, &console(only_space), limits);
    let shown = |source: &str, limits| format!("{:?}", with(source, limits));
    let normal = Limits::default();

    let flat = Limits {
        nesting_depth: 1,
        ..normal
    };
    assert!(!shown("> > a", normal).contains("> a"));
    assert!(shown("> > a", flat).contains("> a"));

    let short = Limits {
        data_chars: 6,
        ..normal
    };
    let picture = "![a](data:abcdef)";
    assert!(shown(picture, normal).contains("data:abcdef"));
    assert!(shown(picture, short).contains(r#"{ shown: "data:a", left_out: 5 }"#));

    let few = Limits {
        lines_with_links: 2,
        ..normal
    };
    let three = "[a](/?space=a)\nb\nc";
    assert!(matches!(
        with(three, normal).as_slice(),
        [BlockNode::Paragraph(_)]
    ));
    assert!(matches!(with(three, few).as_slice(), [BlockNode::Code { code, .. }] if code == three));
    Ok(())
}

#[test]
fn what_only_an_assistant_would_read_is_shown() -> anyhow::Result<()> {
    let all = |source: &str| -> String {
        read(source)
            .iter()
            .map(|block| match block {
                BlockNode::Paragraph(inlines) => plain_text(inlines, str::to_string) + "\n",
                other => format!("{other:?}\n"),
            })
            .collect()
    };
    [
        ("[//]: # (note)", "[//]: # (note)\n"),
        ("a\n\n[b]: c\n[b]: d\n\ne", "a\n[b]: c [b]: d\ne\n"),
        ("[b]: c\ntext", "[b]: c\ntext\n"),
        ("[a](https://example.com \"note\")", "a (note)\n"),
        ("[a](javascript:x \"note\")", "a (note)\n"),
        ("![a](https://example.com \"note\")", "a (note)\n"),
        (
            "[](https://console.example.com/)",
            "https://console.example.com/\n",
        ),
        ("[](javascript:x)", "javascript:x\n"),
        ("[ ](chapter.md)", "chapter.md\n"),
        ("[&nbsp;](https://example.com/a)", "https://example.com/a\n"),
    ]
    .into_iter()
    .for_each(|(source, expected)| assert_eq!(all(source), expected, "{source}"));
    [
        "- a\n\n  [b]: note\n- c",
        "- [b]: note",
        "[one][r] [two][r] ![three][r]\n\n[r]: https://example.com \"note\"",
        "- a\n-\n[b]: note\nc",
        "[b]: note\n> a",
        "[b]: note\n- a\n  - c",
        "- a\n- c\n\n[b]: note",
        "> [b]: note",
        "> a\n>\n> [b]: note\n>\n> c",
        "> - a\n>\n> [b]: note",
        "# a\n[b]: note\n# c",
        "```\na\n```\n[b]: note",
        "| a |\n|---|\n| b | note |",
        "> | a |\n> |---|\n> | b | note | c |",
        "```sh note\na\n```",
    ]
    .into_iter()
    .for_each(|source| {
        let shown = all(source);
        assert_eq!(shown.matches("note").count(), 1, "{source}: {shown}");
    });
    assert_eq!(
        read("- [b]: note\n- 1. [c]: d"),
        read("- \\[b]: note\n- 1. \\[c]: d")
    );
    assert!(!all("> a\n>\n> - b\n>\n>   c\n>\n> d").contains(">"));
    Ok(())
}

#[test]
fn each_heading_has_an_id_of_its_own_and_only_outside_of_lists_and_quotes() -> anyhow::Result<()> {
    ["# a\n# a\n# a 2\n# a", "# a 2\n# a\n# a\n# a"]
        .into_iter()
        .zip([["a", "a-2", "a-2-2", "a-3"], ["a-2", "a", "a-3", "a-4"]])
        .for_each(|(source, expected)| assert_eq!(ids(&read(source)), expected));
    assert_eq!(ids(&read("- # a\n\n# a")), ["a"]);
    assert_eq!(
        read("> # a"),
        [BlockNode::Blockquote(vec![BlockNode::Heading {
            id: None,
            level: HeadingLevel::H1,
            inlines: vec![text("a")],
        }])]
    );
    Ok(())
}

#[test]
fn html_stays_text() -> anyhow::Result<()> {
    assert_eq!(
        read("<script>alert(1)</script>\n\nA <b onclick=\"x\">word</b> &lt;i&gt;"),
        [
            paragraph(vec![text("<script>alert(1)</script>\n")]),
            paragraph(vec![text("A <b onclick=\"x\">word</b> <i>")]),
        ]
    );
    Ok(())
}

#[test]
fn bare_web_addresses_become_links() -> anyhow::Result<()> {
    [
        ("https://example.com", "https://example.com/"),
        (
            "(see HTTP://example.com/a_(b)).",
            "http://example.com/a_(b)",
        ),
        ("[https://example.com/a]", "https://example.com/a"),
        ("**https://example.com/a**:b", "https://example.com/a"),
        ("*https://example.com/a*", "https://example.com/a"),
        ("~~https://example.com/a~~", "https://example.com/a"),
        ("~https://example.com/a~", "https://example.com/a"),
        (
            "https://example.com/__init__.py",
            "https://example.com/__init__.py",
        ),
        (
            "https://example.com/_a_/*b*?c=~d~",
            "https://example.com/_a_/*b*?c=~d~",
        ),
        (
            "\u{43e}\u{442}: https://example.com/\u{449}",
            "https://example.com/%D1%89",
        ),
        ("<https://example.com/a>", "https://example.com/a"),
        ("[a](https://example.com/a)", "https://example.com/a"),
        ("Alice <alice@example.com>", "mailto:alice@example.com"),
        ("[](https://example.com/a)", "https://example.com/a"),
    ]
    .into_iter()
    .for_each(|(source, href)| assert_eq!(hrefs(&parse_inlines(source)), [href], "{source}"));

    assert_eq!(
        read("|https://example.com/a|b|\n|-|-|\n"),
        [BlockNode::Table {
            headers: vec![
                vec![InlineNode::Link {
                    target: LinkTarget::External(Url::parse("https://example.com/a")?),
                    children: vec![text("https://example.com/a")],
                }],
                vec![text("b")],
            ],
            rows: Vec::new(),
        }]
    );
    Ok(())
}

#[test]
fn web_addresses_stay_as_they_are_in_code_images_and_links() -> anyhow::Result<()> {
    assert_eq!(
        read("```\nhttps://example.com\n```\n\n    https://example.com"),
        [
            BlockNode::Code {
                label: String::new(),
                code: "https://example.com".to_string()
            },
            BlockNode::Code {
                label: String::new(),
                code: "https://example.com".to_string()
            },
        ]
    );
    assert_eq!(
        parse_inlines("`https://example.com`"),
        [InlineNode::Code("https://example.com".to_string())]
    );
    assert_eq!(
        parse_inlines("https://example.com/a`b`").last(),
        Some(&InlineNode::Code("b".to_string()))
    );
    assert_eq!(
        parse_inlines("![https://example.com](a.png)"),
        [image("https://example.com"), address("a.png")]
    );
    assert_eq!(
        parse_inlines(
            "![Map][a] <img src=\"https://example.com/a.png\">\n\n[a]: https://example.com/a.png"
        ),
        [
            image("Map"),
            address("https://example.com/a.png"),
            text(" <img src=\"https://example.com/a.png\">"),
            text("[a]: https://example.com/a.png")
        ]
    );
    ["xhttps://a", r"\https://a", r"https://a\_b"]
        .into_iter()
        .for_each(|source| assert_eq!(hrefs(&parse_inlines(source)), [""; 0], "{source}"));
    assert_eq!(parse_inlines(r"\https://a"), [text(r"\https://a")]);
    Ok(())
}

#[test]
fn lists_keep_their_first_number_and_the_blocks_of_an_item() -> anyhow::Result<()> {
    let source = "3. One\n   ```sh\n   a\n     b\n   ```\n   More\n4. Two\n\n   Rest";
    assert_eq!(
        read(source),
        [BlockNode::List {
            start: Some(3),
            items: vec![
                vec![
                    paragraph(vec![text("One")]),
                    BlockNode::Code {
                        label: "sh".to_string(),
                        code: "a\n  b".to_string()
                    },
                    paragraph(vec![text("More")]),
                ],
                vec![paragraph(vec![text("Two")]), paragraph(vec![text("Rest")])],
            ],
        }]
    );
    assert_eq!(
        parse_inlines("Street  \nCity\nCountry"),
        [text("Street"), InlineNode::LineBreak, text("City Country")]
    );
    Ok(())
}

#[test]
fn what_is_nested_too_deep_is_shown_as_it_was_written() -> anyhow::Result<()> {
    fn depth_of(blocks: &[BlockNode]) -> usize {
        let deepest = |blocks: &[BlockNode]| 1 + depth_of(blocks);
        blocks
            .iter()
            .map(|block| match block {
                BlockNode::Blockquote(inner) => deepest(inner),
                BlockNode::List { items, .. } => {
                    items.iter().map(|item| deepest(item)).max().unwrap_or(0)
                }
                _ => 0,
            })
            .max()
            .unwrap_or(0)
    }
    let list: String = (0..12)
        .map(|level| format!("{}- level {level}\n", "  ".repeat(level)))
        .collect();
    let blocks = read(&format!("{list}\nafter"));
    assert_eq!(depth_of(&blocks), Limits::default().nesting_depth);
    assert!(format!("{blocks:?}").contains("- level 11"));
    assert_eq!(blocks.last(), Some(&paragraph(vec![text("after")])));

    let quotes = read(&format!("{}leaf", "> ".repeat(100_000)));
    assert_eq!(depth_of(&quotes), Limits::default().nesting_depth);

    let stars = format!("{}leaf{} after", "*a ".repeat(20), " b*".repeat(20));
    let inlines = parse_inlines(&stars);
    assert_eq!(inlines.last(), Some(&text(" after")));
    assert_eq!(
        plain_text(&inlines, str::to_string).matches('*').count(),
        2 * (20 - Limits::default().nesting_depth)
    );
    Ok(())
}

#[test]
fn an_image_in_a_heading_keeps_the_id_of_the_heading() -> anyhow::Result<()> {
    assert_eq!(
        ids(&read(
            "# ![Map](a.png)\n\n# ![](a.png)\n\n# See ![Map](a.png)"
        )),
        ["image-map", "image", "see-image-map"]
    );
    Ok(())
}
