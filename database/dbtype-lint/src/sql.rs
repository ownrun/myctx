//! Read the rules of SQL types and text columns.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use regex_syntax::hir::{Class, Hir, HirKind, Look, Repetition};
use sqlparser::ast::{
    AlterTableOperation, BinaryOperator, CheckConstraint, ColumnOption, DataType, Expr, Ident,
    InTarget, Spanned as _, Statement, TableConstraint, Value,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::keywords::Keyword;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Span, Token, TokenWithSpan, Tokenizer};

use crate::report::{Finding, Kind, Place, Unreadable};
use crate::rule::{Rule, Set};

/// An SQL type (`CREATE DOMAIN`) or a text column.
#[derive(Debug)]
pub struct Item {
    pub place: Place,
    pub is_domain: bool,
    /// The type that this one is based on, if it is not a built-in one.
    pub base: Option<String>,
    pub is_array: bool,
    /// A foreign key repeats a value of another column.
    pub is_reference: bool,
    pub checks: Vec<(Expr, Place)>,
}

#[derive(Debug, Default)]
pub struct Schema {
    pub items: BTreeMap<String, Item>,
    /// Rules over several columns. They are not about one value.
    pub shared_checks: usize,
    pub findings: Vec<Finding>,
}

struct File<'a> {
    path: &'a Arc<Path>,
}

impl File<'_> {
    fn place(&self, span: Span) -> Place {
        place(self.path, span)
    }
}

fn place(path: &Arc<Path>, span: Span) -> Place {
    let (start, end) = (span.start, span.end);
    let width = if end.line == start.line {
        end.column.saturating_sub(start.column)
    } else {
        u64::from(u16::MAX)
    };
    Place {
        path: Arc::clone(path),
        line: usize::try_from(start.line).unwrap_or(1).max(1),
        column: usize::try_from(start.column).unwrap_or(1).max(1),
        width: usize::try_from(width).unwrap_or(1),
    }
}

impl Schema {
    /// Add the types and tables of one file. Other statements have no rules for values.
    pub fn read(&mut self, path: &Arc<Path>, text: &str) {
        let file = File { path };
        let dialect = PostgreSqlDialect {};
        let tokens = match Tokenizer::new(&dialect, text).tokenize_with_location() {
            Ok(tokens) => tokens,
            Err(err) => {
                let span = Span::new(err.location, err.location);
                return self.refuse(file.place(span), "this SQL file", &err.message);
            }
        };
        tokens
            .split(|token| token.token == Token::SemiColon)
            .for_each(|statement| self.read_statement(&file, statement));
    }

    fn refuse(&mut self, place: Place, what: &str, why: &str) {
        self.findings.push(Finding {
            kind: Kind::NotChecked,
            title: format!("cannot read {what}"),
            places: vec![(place, why.to_owned())],
            notes: Vec::new(),
        });
    }

    fn read_statement(&mut self, file: &File<'_>, tokens: &[TokenWithSpan]) {
        let words: Vec<_> = tokens
            .iter()
            .filter_map(|token| match &token.token {
                Token::Word(word) => Some((word.keyword, token.span)),
                _ => None,
            })
            .take(2)
            .collect();
        let [(verb, start), (object, _)] = words[..] else {
            return;
        };
        let (Keyword::CREATE | Keyword::ALTER, Keyword::TABLE | Keyword::DOMAIN) = (verb, object)
        else {
            return;
        };
        let parsed = Parser::new(&PostgreSqlDialect {})
            .with_tokens_with_locations(tokens.to_vec())
            .parse_statement();
        match parsed {
            Ok(Statement::CreateDomain(domain)) => {
                let checks = domain.constraints.iter().filter_map(|constraint| {
                    let TableConstraint::Check(check) = constraint else {
                        return None;
                    };
                    Some(checked(file, check))
                });
                let (base, is_array, _) = data_type(&domain.data_type);
                let item = Item {
                    place: file.place(domain.name.span()),
                    is_domain: true,
                    base,
                    is_array,
                    is_reference: false,
                    checks: checks.collect(),
                };
                self.items.insert(domain.name.to_string(), item);
            }
            Ok(Statement::CreateTable(table)) => {
                let name = table.name.to_string();
                table.columns.iter().for_each(|column| {
                    let (base, is_array, is_text) = data_type(&column.data_type);
                    if !is_text {
                        return;
                    }
                    let options = column.options.iter().map(|option| &option.option);
                    let checks = options.clone().filter_map(|option| match option {
                        ColumnOption::Check(check) => Some(checked(file, check)),
                        _ => None,
                    });
                    let item = Item {
                        place: file.place(column.name.span),
                        is_domain: false,
                        base,
                        is_array,
                        is_reference: options
                            .clone()
                            .any(|option| matches!(option, ColumnOption::ForeignKey(_))),
                        checks: checks.collect(),
                    };
                    self.items.insert(format!("{name}.{}", column.name), item);
                });
                let columns: Vec<_> = table.columns.iter().map(|c| c.name.clone()).collect();
                table
                    .constraints
                    .iter()
                    .for_each(|constraint| self.constrain(file, &name, &columns, constraint));
            }
            Ok(Statement::AlterTable(alter)) => {
                let name = alter.name.to_string();
                let prefix = format!("{name}.");
                let columns: Vec<_> = self
                    .items
                    .keys()
                    .filter_map(|item| item.strip_prefix(&prefix))
                    .map(Ident::new)
                    .collect();
                alter.operations.iter().for_each(|operation| {
                    if let AlterTableOperation::AddConstraint { constraint, .. } = operation {
                        self.constrain(file, &name, &columns, constraint);
                    }
                });
            }
            Ok(_) => self.refuse(
                file.place(start),
                "this statement",
                "write the type as it is now, with CREATE DOMAIN",
            ),
            Err(err) => self.refuse(file.place(start), "this statement", &err.to_string()),
        }
    }

    /// Give the rule of a table to its column, if it is about only one.
    fn constrain(
        &mut self,
        file: &File<'_>,
        table: &str,
        columns: &[Ident],
        constraint: &TableConstraint,
    ) {
        match constraint {
            TableConstraint::ForeignKey(key) => key.columns.iter().for_each(|column| {
                if let Some(item) = self.items.get_mut(&format!("{table}.{column}")) {
                    item.is_reference = true;
                }
            }),
            TableConstraint::Check(check) => {
                let text = check.expr.to_string();
                let words = Tokenizer::new(&PostgreSqlDialect {}, &text)
                    .tokenize()
                    .unwrap_or_default();
                let used: Vec<_> = columns
                    .iter()
                    .filter(|column| {
                        words.iter().any(|token| match token {
                            Token::Word(word) => word.value == column.value,
                            _ => false,
                        })
                    })
                    .collect();
                if let [column] = used[..] {
                    if let Some(item) = self.items.get_mut(&format!("{table}.{column}")) {
                        item.checks.push(checked(file, check));
                    }
                } else if used
                    .iter()
                    .any(|column| self.items.contains_key(&format!("{table}.{column}")))
                {
                    self.shared_checks += 1;
                }
            }
            _ => {}
        }
    }

    /// The complete rule of a type or column, with the rules of the types it builds on.
    pub fn rule(&self, name: &str) -> Result<Rule, Unreadable> {
        let Some(item) = self.items.get(name) else {
            return Ok(Rule::any());
        };
        let refuse = |what: String| Unreadable {
            what,
            place: item.place.clone(),
        };
        let base = match &item.base {
            None => Rule::any(),
            Some(base) if self.items.contains_key(base) => self.rule(base)?,
            Some(base) => return Err(refuse(format!("the type {base} is not in the SQL files"))),
        };
        if item.is_array && !item.checks.is_empty() {
            return Err(refuse("this rule is about a list, not one text".to_owned()));
        }
        let subject = if item.is_domain {
            "value"
        } else {
            name.rsplit('.').next().unwrap_or(name)
        };
        item.checks.iter().try_fold(base, |rule, (check, place)| {
            let path = &place.path;
            let reader = Reader { subject, path };
            Ok(rule.and(reader.read(check)?))
        })
    }
}

fn checked(file: &File<'_>, check: &CheckConstraint) -> (Expr, Place) {
    ((*check.expr).clone(), file.place(check.expr.span()))
}

/// The custom base type, whether it is a list, and whether it holds text.
fn data_type(data_type: &DataType) -> (Option<String>, bool, bool) {
    let name = data_type.to_string().to_lowercase();
    let (element, is_array) = match name.strip_suffix("[]") {
        Some(element) => (element.to_owned(), true),
        None => (name, false),
    };
    let is_text = element == "text";
    // Custom types have a schema. Those of extensions, such as vectors, hold no text rules.
    let is_custom = matches!(data_type, DataType::Custom(..)) && element.contains('.');
    (is_custom.then_some(element), is_array, is_text || is_custom)
}

struct Reader<'a> {
    /// The name of the value in the rule.
    subject: &'a str,
    path: &'a Arc<Path>,
}

impl Reader<'_> {
    fn refuse<T>(&self, expr: &Expr, what: impl Into<String>) -> Result<T, Unreadable> {
        Err(Unreadable {
            what: what.into(),
            place: place(self.path, expr.span()),
        })
    }

    fn is(&self, expr: &Expr, form: &str) -> bool {
        let expected = form.replace('@', self.subject);
        expr.to_string().to_lowercase().replace(' ', "") == expected
    }

    fn is_length(&self, expr: &Expr) -> bool {
        self.is(expr, "char_length(@)") || self.is(expr, "length(@)")
    }

    fn text(&self, expr: &Expr) -> Result<String, Unreadable> {
        match expr {
            Expr::Value(value) => match &value.value {
                Value::SingleQuotedString(text) => Ok(text.clone()),
                other => self.refuse(expr, format!("expected a text, found {other}")),
            },
            other => self.refuse(expr, format!("expected a text, found {other}")),
        }
    }

    fn number(&self, expr: &Expr) -> Result<usize, Unreadable> {
        expr.to_string()
            .parse()
            .or_else(|_not_a_number| self.refuse(expr, format!("expected a number, found {expr}")))
    }

    fn read(&self, expr: &Expr) -> Result<Rule, Unreadable> {
        use BinaryOperator as Op;
        match expr {
            Expr::Nested(inner) => self.read(inner),
            Expr::BinaryOp {
                left,
                op: Op::And,
                right,
            } => Ok(self.read(left)?.and(self.read(right)?)),
            // A missing value is not a text. The rule is about the others.
            Expr::BinaryOp {
                left,
                op: Op::Or,
                right,
            } if self.is(left, "@isnull") => self.read(right),
            Expr::BinaryOp { left, op, right } if self.is_length(left) => {
                let limit = self.number(right)?;
                match op {
                    Op::LtEq => Ok(Rule::length(0, Some(limit))),
                    Op::Lt if limit > 0 => Ok(Rule::length(0, Some(limit - 1))),
                    Op::GtEq => Ok(Rule::length(limit, None)),
                    Op::Gt => Ok(Rule::length(limit + 1, None)),
                    Op::Eq => Ok(Rule::length(limit, Some(limit))),
                    _ => self.refuse(expr, "cannot read this rule"),
                }
            }
            Expr::Between {
                expr: subject,
                negated: false,
                low,
                high,
            } if self.is_length(subject) => {
                Ok(Rule::length(self.number(low)?, Some(self.number(high)?)))
            }
            Expr::In {
                expr: subject,
                target: InTarget::List(words),
                negated,
                ..
            } if self.is(subject, "@") => {
                let words: Vec<_> = words
                    .iter()
                    .map(|word| self.text(word))
                    .collect::<Result<_, _>>()?;
                Ok(if *negated {
                    Rule::except(words)
                } else {
                    Rule::listed(words)
                })
            }
            Expr::BinaryOp { left, op, right } if self.is(left, "@") => match op {
                Op::PGRegexMatch => self.pattern(right, true),
                Op::PGRegexNotMatch => self.pattern(right, false),
                Op::Eq if self.is(right, "btrim(@)") => Ok(Rule::trimmed(&space())),
                Op::Eq if self.is(right, "lower(@)") => self.refuse(
                    expr,
                    "lower() depends on the Unicode version of the database",
                ),
                Op::Eq => Ok(Rule::listed([self.text(right)?])),
                Op::NotEq => Ok(match self.text(right)? {
                    text if text.is_empty() => Rule::length(1, None),
                    text => Rule::except([text]),
                }),
                _ => self.refuse(expr, "cannot read this rule"),
            },
            Expr::BinaryOp {
                left,
                op: Op::NotEq,
                right,
            } if self.is(left, "btrim(@)") && self.is(right, "''") => Ok(Rule::beyond(space())),
            _ => self.refuse(expr, "cannot read this rule"),
        }
    }

    /// Read a pattern of one character or one run of characters.
    fn pattern(&self, expr: &Expr, matches: bool) -> Result<Rule, Unreadable> {
        let pattern = self.text(expr)?;
        // PostgreSQL counts these as control characters in every language setting.
        let plain = pattern.replace("[:cntrl:]", r"\u0001-\u001f\u007f-\u009f");
        self.check_syntax(expr, &plain)?;
        let parsed = regex_syntax::ParserBuilder::new()
            .dot_matches_new_line(true)
            .build()
            .parse(&plain);
        let hir = match parsed {
            Ok(hir) => hir,
            Err(err) => return self.refuse(expr, format!("cannot read this pattern: {err}")),
        };
        let parts = match hir.kind() {
            HirKind::Concat(parts) => parts.iter().collect(),
            _ => vec![&hir],
        };
        let is_look = |part: Option<&&Hir>, look: Look| {
            part.is_some_and(|part| matches!(part.kind(), HirKind::Look(found) if *found == look))
        };
        let from_start = is_look(parts.first(), Look::Start);
        let to_end = is_look(parts.last(), Look::End);
        let body: Vec<_> = parts
            .into_iter()
            .filter(|part| !matches!(part.kind(), HirKind::Look(Look::Start | Look::End)))
            .collect();
        let rule = match (matches, from_start, to_end, &body[..]) {
            (false, false, false, [one]) => character(one).map(|set| Rule::every(set.not())),
            (false, true, false, [one]) => character(one).map(|set| Rule::first(set.not())),
            (false, false, true, [one]) => character(one).map(|set| Rule::last(set.not())),
            (true, true, true, [one]) => match run(one) {
                Some((set, min, max)) => Some(Rule::every(set).and(Rule::length(min, max))),
                None => character(one).map(|set| Rule::first(set).and(Rule::length(1, Some(1)))),
            },
            (true, true, true, [one, more]) => {
                character(one)
                    .zip(run(more))
                    .map(|(first, (rest, min, max))| {
                        Rule::first(first)
                            .and(Rule::rest(rest))
                            .and(Rule::length(min + 1, max.map(|max| max + 1)))
                    })
            }
            _ => None,
        };
        rule.map_or_else(
            || self.refuse(expr, "this pattern is more than a run of characters"),
            Ok,
        )
    }

    /// Refuse syntax that PostgreSQL and the pattern parser understand differently.
    fn check_syntax(&self, expr: &Expr, pattern: &str) -> Result<(), Unreadable> {
        let escapes = pattern
            .split('\\')
            .skip(1)
            .filter_map(|after| after.chars().next())
            .any(|c| c.is_ascii_alphanumeric() && !matches!(c, 'u' | 'U'));
        let differs = ["[:", "[.", "[=", "&&", "--", "~~", "(?"]
            .into_iter()
            .any(|syntax| pattern.contains(syntax));
        if escapes || differs {
            return self.refuse(
                expr,
                "this pattern can depend on the database or its language",
            );
        }
        Ok(())
    }
}

fn space() -> Set {
    Set::new([(0x20, 0x20)])
}

fn character(hir: &Hir) -> Option<Set> {
    match hir.kind() {
        HirKind::Class(Class::Unicode(class)) => {
            Some(Set::new(class.iter().map(|range| {
                (u32::from(range.start()), u32::from(range.end()))
            })))
        }
        HirKind::Literal(literal) => {
            let text = std::str::from_utf8(&literal.0).ok()?;
            let mut chars = text.chars();
            let one = u32::from(chars.next()?);
            chars.next().is_none().then(|| Set::new([(one, one)]))
        }
        _ => None,
    }
}

fn run(hir: &Hir) -> Option<(Set, usize, Option<usize>)> {
    let HirKind::Repetition(Repetition { min, max, sub, .. }) = hir.kind() else {
        return None;
    };
    let max = max.map(usize::try_from).transpose().ok()?;
    Some((character(sub)?, usize::try_from(*min).ok()?, max))
}
