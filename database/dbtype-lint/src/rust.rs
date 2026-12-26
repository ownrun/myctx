//! Read the rules of marked Rust types: `nutype` newtypes with a `validate` function, and enums.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use proc_macro2::{Delimiter, Group, Span, TokenStream, TokenTree};
use quote::ToTokens as _;
use syn::parse::Parser as _;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned as _;
use syn::{
    Attribute, BinOp, Block, Expr, ExprCall, ExprMethodCall, FnArg, ImplItem, Item, ItemEnum,
    ItemStruct, Lit, LitStr, Meta, Pat, Path as SynPath, RangeLimits, Signature, Stmt, Token, Type,
    UnOp,
};

use crate::report::{Finding, Kind, Place, Unreadable};
use crate::rule::{Rule, Set};

type FilePath = Arc<Path>;

#[derive(Debug)]
enum Definition {
    Struct(ItemStruct),
    Enum(ItemEnum),
}

#[derive(Debug)]
pub struct Marked {
    pub name: String,
    pub place: Place,
    /// The SQL types and columns named by `#[dbtype(...)]`.
    pub targets: Vec<(String, Place)>,
    definition: Definition,
    path: FilePath,
}

#[derive(Debug)]
struct Function {
    signature: Signature,
    block: Block,
    path: FilePath,
}

/// The source of a crate.
#[derive(Debug, Default)]
pub struct Crate {
    pub types: Vec<Marked>,
    /// By type, or an empty name for free functions, and by name.
    functions: BTreeMap<(String, String), Function>,
    constants: BTreeMap<(String, String), Expr>,
    macros: BTreeMap<String, (Vec<String>, TokenStream)>,
    /// Macros can be used before the file that defines them is read.
    calls: Vec<(FilePath, SynPath, TokenStream)>,
    pub findings: Vec<Finding>,
}

fn place(path: &FilePath, span: Span) -> Place {
    let (start, end) = (span.start(), span.end());
    let width = if end.line == start.line {
        end.column.saturating_sub(start.column)
    } else {
        usize::from(u16::MAX)
    };
    Place {
        path: Arc::clone(path),
        line: start.line.max(1),
        column: start.column + 1,
        width,
    }
}

fn last_segment(path: &SynPath) -> String {
    path.segments
        .last()
        .map(|segment| segment.ident.to_string())
        .unwrap_or_default()
}

fn is_test(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .meta
                .to_token_stream()
                .to_string()
                .contains("test")
    })
}

impl Crate {
    pub fn read(&mut self, path: &FilePath, text: &str) {
        match syn::parse_file(text) {
            Ok(file) => self.read_items(path, file.items),
            Err(err) => self.findings.push(Finding {
                kind: Kind::NotChecked,
                title: "cannot read this Rust file".to_owned(),
                places: vec![(place(path, err.span()), err.to_string())],
                notes: Vec::new(),
            }),
        }
    }

    /// Read what simple macros of the crate produce. Call this after the last file.
    pub fn expand_macros(&mut self) {
        std::mem::take(&mut self.calls)
            .into_iter()
            .for_each(|(path, name, arguments)| {
                let Some((parameters, body)) = self.macros.get(&last_segment(&name)) else {
                    return;
                };
                let values = split_commas(arguments);
                if values.len() != parameters.len() {
                    return;
                }
                let values: BTreeMap<_, _> = parameters.iter().cloned().zip(values).collect();
                if let Ok(file) = syn::parse2::<syn::File>(substitute(body.clone(), &values)) {
                    self.read_items(&path, file.items);
                }
            });
    }

    fn read_items(&mut self, path: &FilePath, items: Vec<Item>) {
        items.into_iter().for_each(|item| match item {
            Item::Mod(module) if !is_test(&module.attrs) => {
                let (_, items) = module.content.unwrap_or_default();
                self.read_items(path, items);
            }
            Item::Struct(item) => {
                let (name, attributes) = (item.ident.clone(), item.attrs.clone());
                self.read_type(path, &name, &attributes, Definition::Struct(item));
            }
            Item::Enum(item) => {
                let (name, attributes) = (item.ident.clone(), item.attrs.clone());
                self.read_type(path, &name, &attributes, Definition::Enum(item));
            }
            Item::Fn(item) => {
                let function = Function {
                    signature: item.sig,
                    block: *item.block,
                    path: Arc::clone(path),
                };
                let name = function.signature.ident.to_string();
                self.functions.insert((String::new(), name), function);
            }
            Item::Const(item) => {
                let key = (String::new(), item.ident.to_string());
                self.constants.insert(key, *item.expr);
            }
            Item::Impl(item) if item.trait_.is_none() => {
                let Type::Path(ty) = &*item.self_ty else {
                    return;
                };
                let ty = last_segment(&ty.path);
                item.items.into_iter().for_each(|item| match item {
                    ImplItem::Fn(item) => {
                        let function = Function {
                            signature: item.sig,
                            block: item.block,
                            path: Arc::clone(path),
                        };
                        let name = function.signature.ident.to_string();
                        self.functions.insert((ty.clone(), name), function);
                    }
                    ImplItem::Const(item) => {
                        let key = (ty.clone(), item.ident.to_string());
                        self.constants.insert(key, item.expr);
                    }
                    _ => {}
                });
            }
            Item::Macro(item) => match item.ident {
                Some(name) => {
                    if let Some(definition) = macro_definition(item.mac.tokens) {
                        self.macros.insert(name.to_string(), definition);
                    }
                }
                None => self
                    .calls
                    .push((Arc::clone(path), item.mac.path, item.mac.tokens)),
            },
            _ => {}
        });
    }

    fn read_type(
        &mut self,
        path: &FilePath,
        name: &syn::Ident,
        attributes: &[Attribute],
        definition: Definition,
    ) {
        let marks = attributes
            .iter()
            .filter(|attribute| last_segment(attribute.path()) == "dbtype")
            .map(|attribute| {
                attribute.parse_args_with(Punctuated::<LitStr, Token![,]>::parse_terminated)
            });
        let marks: Result<Vec<_>, _> = marks.collect();
        match marks {
            Ok(marks) if marks.is_empty() => {}
            Ok(marks) => self.types.push(Marked {
                name: name.to_string(),
                place: place(path, name.span()),
                targets: marks
                    .into_iter()
                    .flatten()
                    .map(|target| (target.value(), place(path, target.span())))
                    .collect(),
                definition,
                path: Arc::clone(path),
            }),
            Err(err) => self.findings.push(Finding {
                kind: Kind::NotChecked,
                title: format!("cannot read the mark of {name}"),
                places: vec![(
                    place(path, err.span()),
                    "write #[dbtype(\"schema.name\")]".into(),
                )],
                notes: Vec::new(),
            }),
        }
    }

    /// Which texts the type stores: what `validate` accepts, after the clean-up.
    pub fn rule(&self, marked: &Marked) -> Result<Rule, Unreadable> {
        match &marked.definition {
            Definition::Struct(item) => self.newtype_rule(marked, item),
            Definition::Enum(item) => enum_rule(&marked.path, item),
        }
    }

    fn newtype_rule(&self, marked: &Marked, item: &ItemStruct) -> Result<Rule, Unreadable> {
        let refuse = |span: Span, what: &str| Unreadable {
            what: what.to_owned(),
            place: place(&marked.path, span),
        };
        let Some(nutype) = item
            .attrs
            .iter()
            .find(|attribute| last_segment(attribute.path()) == "nutype")
        else {
            return Err(refuse(
                item.ident.span(),
                "only nutype types and enums can be read",
            ));
        };
        let list = |attribute: &Meta| match attribute {
            Meta::List(list) => list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .map_err(|err| refuse(err.span(), "cannot read these options")),
            other => Err(refuse(other.span(), "cannot read these options")),
        };
        list(&nutype.meta)?
            .iter()
            .try_fold(Rule::any(), |rule, option| {
                let is_clean_up = option.path().is_ident("sanitize");
                if !is_clean_up && !option.path().is_ident("validate") {
                    return Ok(rule);
                }
                list(option)?.iter().try_fold(rule, |rule, step| {
                    let function = match step {
                        Meta::NameValue(pair) if pair.path.is_ident("with") => Some(&pair.value),
                        _ => None,
                    };
                    let more = match (is_clean_up, function) {
                        (true, None) if step.path().is_ident("trim") => {
                            Rule::trimmed(&Set::of(char::is_whitespace))
                        }
                        (true, None) if step.path().is_ident("lowercase") => {
                            Rule::every(Set::of(|c| c.to_lowercase().eq([c])))
                        }
                        (true, Some(Expr::Path(function))) => {
                            self.clean_up(marked, &function.path)?
                        }
                        (false, Some(Expr::Path(function))) => {
                            self.validate(&marked.name, &function.path, &marked.path)?
                        }
                        (false, None) if step.path().is_ident("error") => Rule::any(),
                        _ => return Err(refuse(step.span(), "cannot read this step")),
                    };
                    Ok(rule.and(more))
                })
            })
    }

    /// A clean-up function that only calls `to_ascii_lowercase`.
    fn clean_up(&self, marked: &Marked, path: &SynPath) -> Result<Rule, Unreadable> {
        let key = function_key(&marked.name, path);
        let body = self
            .functions
            .get(&key)
            .or_else(|| self.functions.get(&(String::new(), key.1.clone())))
            .map(|function| &function.block.stmts[..]);
        match body {
            Some([Stmt::Expr(Expr::MethodCall(call), None)])
                if call.method == "to_ascii_lowercase" =>
            {
                Ok(Rule::every(Set::of(|c| !c.is_ascii_uppercase())))
            }
            _ => Err(Unreadable {
                what: "cannot tell what this function changes".to_owned(),
                place: place(&marked.path, path.span()),
            }),
        }
    }

    fn validate(&self, ty: &str, path: &SynPath, used: &FilePath) -> Result<Rule, Unreadable> {
        let key = function_key(ty, path);
        let Some(function) = self.functions.get(&key) else {
            return Err(Unreadable {
                what: format!("cannot find {}::{}", key.0, key.1),
                place: place(used, path.span()),
            });
        };
        let mut reader = Reader {
            source: self,
            ty: &key.0,
            path: &function.path,
            names: BTreeMap::new(),
            counts_bytes: None,
        };
        if let Some(FnArg::Typed(argument)) = function.signature.inputs.first()
            && let Pat::Ident(name) = &*argument.pat
        {
            reader.names.insert(name.ident.to_string(), Name::Text);
        }
        let rule = function
            .block
            .stmts
            .iter()
            .try_fold(Rule::any(), |rule, statement| {
                Ok(rule.and(reader.statement(statement)?))
            })?;
        // For other characters, a number of bytes is not a number of characters.
        match reader.counts_bytes {
            Some(span) if !(rule.first.is_ascii() && rule.rest.is_ascii()) => {
                reader.refuse(span, "this counts bytes, SQL counts characters")
            }
            _ => Ok(rule),
        }
    }
}

fn function_key(ty: &str, path: &SynPath) -> (String, String) {
    let names: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match &names[..] {
        [.., owner, name] if owner != "Self" => (owner.clone(), name.clone()),
        [.., name] => (ty.to_owned(), name.clone()),
        [] => (ty.to_owned(), String::new()),
    }
}

fn enum_rule(path: &FilePath, item: &ItemEnum) -> Result<Rule, Unreadable> {
    let refuse = |span: Span, what: &str| Unreadable {
        what: what.to_owned(),
        place: place(path, span),
    };
    let option = |attributes: &[Attribute], name: &str| {
        attributes
            .iter()
            .filter(|attribute| attribute.path().is_ident("strum"))
            .filter_map(|attribute| {
                attribute
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .ok()
            })
            .flatten()
            .find_map(|option| match option {
                Meta::NameValue(pair) if pair.path.is_ident(name) => match pair.value {
                    Expr::Lit(value) => match value.lit {
                        Lit::Str(text) => Some(text.value()),
                        _ => None,
                    },
                    _ => None,
                },
                _ => None,
            })
    };
    let style = option(&item.attrs, "serialize_all");
    let words = item.variants.iter().map(|variant| {
        if !variant.fields.is_empty() {
            return Err(refuse(
                variant.span(),
                "a variant with fields is not one text",
            ));
        }
        let name = variant.ident.to_string();
        let own = option(&variant.attrs, "to_string").or(option(&variant.attrs, "serialize"));
        match (own, style.as_deref()) {
            (Some(text), _) => Ok(text),
            (None, Some("lowercase")) => Ok(name.to_lowercase()),
            (None, Some("snake_case")) => Ok(snake_case(&name)),
            _ => Err(refuse(
                variant.span(),
                "cannot tell the text of this variant",
            )),
        }
    });
    Ok(Rule::listed(words.collect::<Result<Vec<_>, _>>()?))
}

fn snake_case(name: &str) -> String {
    name.char_indices().fold(String::new(), |mut out, (at, c)| {
        if at > 0 && c.is_ascii_uppercase() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
        out
    })
}

#[derive(Debug, Clone, Copy)]
enum Name {
    Text,
    /// The characters of the text. After `next()`, all but the first.
    Chars {
        rest: bool,
    },
    First,
    Length,
}

/// Follows a `validate` function: every way to `Err` is a condition that the value must not meet.
struct Reader<'a> {
    source: &'a Crate,
    ty: &'a str,
    path: &'a FilePath,
    names: BTreeMap<String, Name>,
    counts_bytes: Option<Span>,
}

impl Reader<'_> {
    fn refuse<T>(&self, span: Span, what: &str) -> Result<T, Unreadable> {
        Err(Unreadable {
            what: what.to_owned(),
            place: place(self.path, span),
        })
    }

    fn statement(&mut self, statement: &Stmt) -> Result<Rule, Unreadable> {
        match statement {
            Stmt::Local(local) => {
                let Some(init) = &local.init else {
                    return self.refuse(local.span(), "cannot read this line");
                };
                match (&local.pat, &init.diverge) {
                    (Pat::Ident(name), None) => {
                        let value = self.value(&init.expr)?;
                        self.names.insert(name.ident.to_string(), value);
                        Ok(Rule::any())
                    }
                    // let Some(first) = chars.next() else { return Err(...) };
                    (Pat::TupleStruct(some), Some((_, otherwise)))
                        if last_segment(&some.path) == "Some" && is_error(otherwise) =>
                    {
                        self.take_first(some.elems.first(), &init.expr)
                    }
                    _ => self.refuse(local.span(), "cannot read this line"),
                }
            }
            Stmt::Expr(Expr::If(test), _) => {
                let returns_error = matches!(
                    &test.then_branch.stmts[..],
                    [Stmt::Expr(Expr::Return(value), _)]
                        if value.expr.as_deref().is_some_and(is_err_call)
                );
                if !returns_error || test.else_branch.is_some() {
                    return self
                        .refuse(test.span(), "only `if ... { return Err(...) }` can be read");
                }
                self.condition(&test.cond, false)
            }
            Stmt::Expr(value, _) => self.result(value),
            other => self.refuse(other.span(), "cannot read this line"),
        }
    }

    /// `Ok(())`, or the answer of another `validate`.
    fn result(&self, value: &Expr) -> Result<Rule, Unreadable> {
        match value {
            Expr::Try(inner) => self.result(&inner.expr),
            Expr::MethodCall(call) if call.method == "map_err" => self.result(&call.receiver),
            Expr::Call(ExprCall { func, args, .. }) => match &**func {
                Expr::Path(function) if function.path.is_ident("Ok") => Ok(Rule::any()),
                Expr::Path(function) if args.len() == 1 && args.iter().all(|a| self.is_text(a)) => {
                    self.source.validate(self.ty, &function.path, self.path)
                }
                _ => self.refuse(value.span(), "cannot read this result"),
            },
            _ => self.refuse(value.span(), "cannot read this result"),
        }
    }

    fn take_first(&mut self, name: Option<&Pat>, value: &Expr) -> Result<Rule, Unreadable> {
        if let (Some(Pat::Ident(name)), Expr::MethodCall(call)) = (name, value)
            && call.method == "next"
            && let Some(chars) = ident(&call.receiver)
            && let Some(Name::Chars { rest: false }) = self.names.get(&chars)
        {
            self.names.insert(chars, Name::Chars { rest: true });
            self.names.insert(name.ident.to_string(), Name::First);
            return Ok(Rule::length(1, None));
        }
        self.refuse(value.span(), "cannot read this line")
    }

    fn name(&self, expr: &Expr) -> Option<Name> {
        self.names.get(&ident(expr)?).copied()
    }

    fn is_text(&self, expr: &Expr) -> bool {
        matches!(self.name(expr), Some(Name::Text))
    }

    /// Whether the expression is a method without arguments on the text itself.
    fn is_text_method(&self, expr: &Expr, method: &str) -> bool {
        matches!(expr, Expr::MethodCall(call)
            if call.method == method && call.args.is_empty() && self.is_text(&call.receiver))
    }

    fn value(&mut self, expr: &Expr) -> Result<Name, Unreadable> {
        if self.is_text_method(expr, "chars") {
            return Ok(Name::Chars { rest: false });
        }
        if self.is_length(expr) {
            return Ok(Name::Length);
        }
        self.refuse(expr.span(), "cannot read this value")
    }

    fn is_length(&mut self, expr: &Expr) -> bool {
        if self.is_text_method(expr, "len") {
            self.counts_bytes = Some(expr.span());
            return true;
        }
        matches!(self.name(expr), Some(Name::Length))
            || matches!(expr, Expr::MethodCall(call)
                if call.method == "count" && self.is_text_method(&call.receiver, "chars"))
    }

    /// The rule for texts where the condition has this answer.
    fn condition(&mut self, expr: &Expr, answer: bool) -> Result<Rule, Unreadable> {
        match expr {
            Expr::Paren(inner) => self.condition(&inner.expr, answer),
            Expr::Unary(unary) if matches!(unary.op, UnOp::Not(_)) => {
                self.condition(&unary.expr, !answer)
            }
            Expr::Binary(binary) => {
                let both = matches!(
                    (&binary.op, answer),
                    (BinOp::Or(_), false) | (BinOp::And(_), true)
                );
                if both {
                    let left = self.condition(&binary.left, answer)?;
                    return Ok(left.and(self.condition(&binary.right, answer)?));
                }
                if self.is_length(&binary.left) {
                    let limit = self.number(&binary.right)?;
                    return self.length(binary.span(), &binary.op, limit, answer);
                }
                // s != s.trim()
                if matches!(
                    (&binary.op, answer),
                    (BinOp::Ne(_), false) | (BinOp::Eq(_), true)
                ) && self.is_text(&binary.left)
                    && self.is_text_method(&binary.right, "trim")
                {
                    return Ok(Rule::trimmed(&Set::of(char::is_whitespace)));
                }
                self.first_condition(expr, answer)
                    .unwrap_or_else(|| self.refuse(expr.span(), "cannot read this condition"))
            }
            Expr::MethodCall(call) => self.method_condition(call, answer),
            Expr::Macro(_) => match self.first_condition(expr, answer) {
                Some(rule) => rule,
                None => self.refuse(expr.span(), "cannot read this condition"),
            },
            _ => self.refuse(expr.span(), "cannot read this condition"),
        }
    }

    fn method_condition(
        &mut self,
        call: &ExprMethodCall,
        answer: bool,
    ) -> Result<Rule, Unreadable> {
        let receiver = strip(&call.receiver);
        let argument = call.args.first();
        match (call.method.to_string().as_str(), argument) {
            ("is_empty", None) if !answer && self.is_text(receiver) => Ok(Rule::length(1, None)),
            ("is_empty", None) if !answer && self.is_text_method(receiver, "trim") => {
                Ok(Rule::beyond(Set::of(char::is_whitespace)))
            }
            // (MIN..=MAX).contains(&len)
            ("contains", Some(value)) if answer && matches!(receiver, Expr::Range(_)) => {
                if let Expr::Range(range) = receiver
                    && let (Some(min), Some(max)) = (&range.start, &range.end)
                    && matches!(range.limits, RangeLimits::Closed(_))
                    && self.is_length(strip(value))
                {
                    return Ok(Rule::length(self.number(min)?, Some(self.number(max)?)));
                }
                self.refuse(call.span(), "cannot read this condition")
            }
            ("contains", Some(value)) if !answer && self.is_text(strip(value)) => {
                Ok(Rule::except(self.words(receiver)?))
            }
            (name @ ("all" | "any"), Some(test)) if (name == "all") == answer => {
                let bytes = self.is_text_method(receiver, "bytes");
                let rest = match self.name(receiver) {
                    Some(Name::Chars { rest }) => rest,
                    _ if bytes || self.is_text_method(receiver, "chars") => false,
                    _ => return self.refuse(receiver.span(), "cannot read this list"),
                };
                let set = self.test(test)?;
                if bytes && !set.is_ascii() {
                    return self.refuse(call.span(), "this checks bytes, SQL checks characters");
                }
                let set = if name == "all" { set } else { set.not() };
                Ok(if rest {
                    Rule::rest(set)
                } else {
                    Rule::every(set)
                })
            }
            _ => {
                let expr = Expr::MethodCall(call.clone());
                match self.first_condition(&expr, answer) {
                    Some(rule) => rule,
                    None => self.refuse(call.span(), "cannot read this condition"),
                }
            }
        }
    }

    /// A test of the first character, such as `first.is_ascii_lowercase()`.
    fn first_condition(&self, expr: &Expr, answer: bool) -> Option<Result<Rule, Unreadable>> {
        let (name, _) = self
            .names
            .iter()
            .find(|(_, name)| matches!(name, Name::First))?;
        let set = self.characters(expr, name);
        Some(set.map(|set| Rule::first(if answer { set } else { set.not() })))
    }

    fn length(
        &self,
        span: Span,
        op: &BinOp,
        limit: usize,
        answer: bool,
    ) -> Result<Rule, Unreadable> {
        match (op, answer) {
            (BinOp::Gt(_), false) | (BinOp::Le(_), true) => Ok(Rule::length(0, Some(limit))),
            (BinOp::Lt(_), false) | (BinOp::Ge(_), true) => Ok(Rule::length(limit, None)),
            (BinOp::Ne(_), false) | (BinOp::Eq(_), true) => Ok(Rule::length(limit, Some(limit))),
            _ => self.refuse(span, "cannot read this comparison"),
        }
    }

    fn constant(&self, path: &SynPath) -> Option<&Expr> {
        let key = function_key(self.ty, path);
        let own = self.source.constants.get(&key);
        own.or_else(|| self.source.constants.get(&(String::new(), key.1)))
    }

    fn number(&self, expr: &Expr) -> Result<usize, Unreadable> {
        let found = match expr {
            Expr::Lit(value) => match &value.lit {
                Lit::Int(number) => number.base10_parse().ok(),
                _ => None,
            },
            Expr::Path(path) => match self.constant(&path.path) {
                Some(value) => return self.number(value),
                None => None,
            },
            _ => None,
        };
        found.map_or_else(|| self.refuse(expr.span(), "cannot find this number"), Ok)
    }

    fn words(&self, expr: &Expr) -> Result<Vec<String>, Unreadable> {
        match strip(expr) {
            Expr::Path(path) => match self.constant(&path.path) {
                Some(value) => self.words(value),
                None => self.refuse(expr.span(), "cannot find this list"),
            },
            Expr::Array(array) => array
                .elems
                .iter()
                .map(|word| match word {
                    Expr::Lit(value) => match &value.lit {
                        Lit::Str(text) => Ok(text.value()),
                        _ => self.refuse(word.span(), "expected a text"),
                    },
                    _ => self.refuse(word.span(), "expected a text"),
                })
                .collect(),
            _ => self.refuse(expr.span(), "cannot find this list"),
        }
    }

    /// The characters that pass a closure or a function such as `char::is_control`.
    fn test(&self, test: &Expr) -> Result<Set, Unreadable> {
        match test {
            Expr::Closure(closure) => {
                let argument = closure.inputs.first().map(|pattern| match pattern {
                    Pat::Reference(inner) => &*inner.pat,
                    other => other,
                });
                match argument {
                    Some(Pat::Ident(name)) => {
                        self.characters(&closure.body, &name.ident.to_string())
                    }
                    _ => self.refuse(closure.span(), "cannot read this test"),
                }
            }
            Expr::Path(function) => match known_set(&last_segment(&function.path)) {
                Some(set) => Ok(set),
                None => self.refuse(test.span(), "cannot read this test"),
            },
            _ => self.refuse(test.span(), "cannot read this test"),
        }
    }

    fn characters(&self, expr: &Expr, name: &str) -> Result<Set, Unreadable> {
        let is_name = |expr: &Expr| ident(strip(expr)).is_some_and(|found| found == name);
        match expr {
            Expr::Paren(inner) => self.characters(&inner.expr, name),
            Expr::Unary(unary) if matches!(unary.op, UnOp::Not(_)) => {
                Ok(self.characters(&unary.expr, name)?.not())
            }
            Expr::Binary(binary) => match binary.op {
                BinOp::Or(_) => Ok(self
                    .characters(&binary.left, name)?
                    .or(&self.characters(&binary.right, name)?)),
                BinOp::And(_) => Ok(self
                    .characters(&binary.left, name)?
                    .and(&self.characters(&binary.right, name)?)),
                BinOp::Eq(_) | BinOp::Ne(_) if is_name(&binary.left) => {
                    let set = self.literal(&binary.right)?;
                    let one = Set::new([(set, set)]);
                    Ok(if matches!(binary.op, BinOp::Eq(_)) {
                        one
                    } else {
                        one.not()
                    })
                }
                _ => self.refuse(expr.span(), "cannot read this test"),
            },
            Expr::MethodCall(call) if call.args.is_empty() && is_name(&call.receiver) => {
                match known_set(&call.method.to_string()) {
                    Some(set) => Ok(set),
                    None => self.refuse(call.span(), "cannot read this test"),
                }
            }
            Expr::Macro(call) if call.mac.path.is_ident("matches") => {
                let parts = |input: syn::parse::ParseStream<'_>| {
                    let value: Expr = input.parse()?;
                    input.parse::<Token![,]>()?;
                    let pattern = Pat::parse_multi_with_leading_vert(input)?;
                    input.parse::<Option<Token![,]>>()?;
                    Ok((value, pattern))
                };
                match parts.parse2(call.mac.tokens.clone()) {
                    Ok((value, pattern)) if is_name(&value) => self.pattern(&pattern),
                    _ => self.refuse(expr.span(), "cannot read this test"),
                }
            }
            _ => self.refuse(expr.span(), "cannot read this test"),
        }
    }

    fn pattern(&self, pattern: &Pat) -> Result<Set, Unreadable> {
        match pattern {
            Pat::Or(cases) => cases
                .cases
                .iter()
                .try_fold(Set::none(), |set, case| Ok(set.or(&self.pattern(case)?))),
            Pat::Paren(inner) => self.pattern(&inner.pat),
            Pat::Lit(value) => {
                let one = self.literal(&Expr::Lit(value.clone()))?;
                Ok(Set::new([(one, one)]))
            }
            Pat::Range(range) if matches!(range.limits, RangeLimits::Closed(_)) => {
                match (&range.start, &range.end) {
                    (Some(from), Some(to)) => {
                        Ok(Set::new([(self.literal(from)?, self.literal(to)?)]))
                    }
                    _ => self.refuse(pattern.span(), "cannot read this range"),
                }
            }
            _ => self.refuse(pattern.span(), "cannot read this pattern"),
        }
    }

    fn literal(&self, expr: &Expr) -> Result<u32, Unreadable> {
        match expr {
            Expr::Lit(value) => match &value.lit {
                Lit::Char(c) => Ok(u32::from(c.value())),
                Lit::Byte(b) => Ok(u32::from(b.value())),
                _ => self.refuse(expr.span(), "expected a character"),
            },
            _ => self.refuse(expr.span(), "expected a character"),
        }
    }
}

/// The standard tests, with the answers of the standard library itself.
fn known_set(name: &str) -> Option<Set> {
    let test: fn(char) -> bool = match name {
        "is_ascii_alphabetic" => |c| c.is_ascii_alphabetic(),
        "is_ascii_alphanumeric" => |c| c.is_ascii_alphanumeric(),
        "is_ascii_digit" => |c| c.is_ascii_digit(),
        "is_ascii_hexdigit" => |c| c.is_ascii_hexdigit(),
        "is_ascii_lowercase" => |c| c.is_ascii_lowercase(),
        "is_ascii_uppercase" => |c| c.is_ascii_uppercase(),
        "is_control" => char::is_control,
        "is_whitespace" => char::is_whitespace,
        _ => return None,
    };
    Some(Set::of(test))
}

fn strip(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(inner) => strip(&inner.expr),
        Expr::Reference(inner) => strip(&inner.expr),
        Expr::Unary(unary) if matches!(unary.op, UnOp::Deref(_)) => strip(&unary.expr),
        other => other,
    }
}

fn ident(expr: &Expr) -> Option<String> {
    match strip(expr) {
        Expr::Path(path) => path.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

fn is_err_call(expr: &Expr) -> bool {
    matches!(expr, Expr::Call(call)
        if matches!(&*call.func, Expr::Path(path) if path.path.is_ident("Err")))
}

/// `{ return Err(...); }`
fn is_error(expr: &Expr) -> bool {
    matches!(expr, Expr::Block(block)
        if matches!(&block.block.stmts[..], [Stmt::Expr(Expr::Return(value), _)]
            if value.expr.as_deref().is_some_and(is_err_call)))
}

/// The parameters and the body of a macro with one arm and no repetition.
fn macro_definition(tokens: TokenStream) -> Option<(Vec<String>, TokenStream)> {
    let mut groups = tokens.into_iter().filter_map(|token| match token {
        TokenTree::Group(group) => Some(group.stream()),
        _ => None,
    });
    let (Some(pattern), Some(body), None) = (groups.next(), groups.next(), groups.next()) else {
        return None;
    };
    let parameters = split_commas(pattern).into_iter().map(|parameter| {
        let mut tokens = parameter.into_iter();
        match (tokens.next(), tokens.next()) {
            (Some(TokenTree::Punct(dollar)), Some(TokenTree::Ident(name)))
                if dollar.as_char() == '$' =>
            {
                Some(name.to_string())
            }
            _ => None,
        }
    });
    Some((parameters.collect::<Option<_>>()?, body))
}

fn split_commas(tokens: TokenStream) -> Vec<TokenStream> {
    let is_comma = |token: &TokenTree| matches!(token, TokenTree::Punct(p) if p.as_char() == ',');
    let tokens: Vec<_> = tokens.into_iter().collect();
    tokens
        .split(is_comma)
        .filter(|part| !part.is_empty())
        .map(|part| part.iter().cloned().collect())
        .collect()
}

fn substitute(tokens: TokenStream, values: &BTreeMap<String, TokenStream>) -> TokenStream {
    let mut tokens = tokens.into_iter().peekable();
    std::iter::from_fn(move || {
        let token = tokens.next()?;
        Some(match token {
            TokenTree::Punct(dollar) if dollar.as_char() == '$' => {
                let value = match tokens.peek() {
                    Some(TokenTree::Ident(name)) => values.get(&name.to_string()).cloned(),
                    _ => None,
                };
                match value {
                    Some(value) => {
                        tokens.next();
                        value
                    }
                    None => TokenTree::Punct(dollar).into(),
                }
            }
            TokenTree::Group(group) => {
                let inner = substitute(group.stream(), values);
                let mut new = Group::new(group.delimiter(), inner);
                new.set_span(group.span());
                debug_assert_ne!(new.delimiter(), Delimiter::None);
                TokenTree::Group(new).into()
            }
            other => other.into(),
        })
    })
    .collect()
}
