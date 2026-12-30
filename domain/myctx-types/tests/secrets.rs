//! Refuses a derived `Debug` that would show a secret, so that nobody has to think of it.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use rstest::rstest;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Fields, GenericArgument, Ident, ItemEnum, ItemStruct, PathArguments, Token, Type,
};

/// The last word of a name that says that the value is a secret.
const SECRETS: &[&str] = &[
    "apikey",
    "credentials",
    "csrf",
    "nonce",
    "passphrase",
    "password",
    "privatekey",
    "secret",
    "token",
    "verifier",
];

/// These only sound like one.
const NO_SECRETS: &[&str] = &[
    // Where a long list of S3 goes on.
    "ListObjectsV2Output.next_continuation_token",
];

#[derive(Default)]
struct Shown(Vec<String>);

impl Shown {
    fn add(&mut self, owner: &Ident, fields: &Fields) {
        self.0.extend(fields.iter().filter_map(|field| {
            let name = field.ident.as_ref().unwrap_or(owner).to_string();
            let words = name.replace('_', "").to_lowercase();
            let is_secret = SECRETS.iter().any(|secret| words.ends_with(secret));
            (is_secret && shows_itself(&field.ty)).then(|| format!("{owner}.{name}"))
        }));
    }
}

impl<'ast> Visit<'ast> for Shown {
    fn visit_item_struct(&mut self, item: &'ast ItemStruct) {
        if derives_debug(&item.attrs) {
            self.add(&item.ident, &item.fields);
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast ItemEnum) {
        if derives_debug(&item.attrs) {
            item.variants
                .iter()
                .for_each(|variant| self.add(&variant.ident, &variant.fields));
        }
        visit::visit_item_enum(self, item);
    }
}

fn derives_debug(attributes: &[Attribute]) -> bool {
    attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("derive"))
        .filter_map(|attribute| {
            attribute
                .parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
                .ok()
        })
        .flatten()
        .any(|derived| {
            derived
                .segments
                .last()
                .is_some_and(|last| last.ident == "Debug")
        })
}

/// Whether `Debug` of this type shows the text or the bytes, also inside of an `Option` or a list.
fn shows_itself(ty: &Type) -> bool {
    match ty {
        Type::Reference(reference) => shows_itself(&reference.elem),
        Type::Slice(slice) => shows_itself(&slice.elem),
        Type::Array(array) => shows_itself(&array.elem),
        Type::Tuple(tuple) => tuple.elems.iter().any(shows_itself),
        Type::Path(path) => path.path.segments.last().is_some_and(|last| {
            match (last.ident.to_string().as_str(), &last.arguments) {
                ("String" | "str" | "u8" | "Value", _) => true,
                (
                    "Option" | "Vec" | "Box" | "Arc" | "Cow",
                    PathArguments::AngleBracketed(inner),
                ) => inner
                    .args
                    .iter()
                    .any(|inner| matches!(inner, GenericArgument::Type(ty) if shows_itself(ty))),
                _ => false,
            }
        }),
        _ => false,
    }
}

fn shown_secrets(source: &str) -> Result<Vec<String>> {
    let mut shown = Shown::default();
    shown.visit_file(&syn::parse_file(source)?);
    Ok(shown.0)
}

fn rust_files(folder: &Path) -> Result<Vec<PathBuf>> {
    let files: Vec<_> = fs::read_dir(folder)
        .with_context(|| format!("reading {}", folder.display()))?
        .map(|entry| {
            let path = entry?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with('.') || name.starts_with("target") || path.is_symlink() {
                Ok(Vec::new())
            } else if path.is_dir() {
                rust_files(&path)
            } else if name.ends_with(".rs") {
                Ok(vec![path])
            } else {
                Ok(Vec::new())
            }
        })
        .collect::<Result<_>>()?;
    Ok(files.concat())
}

#[test]
fn no_derived_debug_shows_a_secret() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let shown: Vec<_> = rust_files(&root)?
        .iter()
        .map(|file| {
            shown_secrets(&fs::read_to_string(file)?)
                .with_context(|| format!("reading {}", file.display()))
        })
        .collect::<Result<_>>()?;
    let mut shown = shown.concat();
    shown.sort();
    assert_eq!(
        shown,
        NO_SECRETS,
        "\nThe left list has the fields that a derived `Debug` shows although their name says that they are secret. Make \
         such a field a `SecretString` or `SecretBox`, or write `Debug` and `Display` without it. If it is no secret, \
         add it to `NO_SECRETS` in {} and say why.",
        file!()
    );
    Ok(())
}

#[rstest]
#[case::text("#[derive(Clone, Debug)] struct A { password: String }", &["A.password"])]
#[case::full_path("#[derive(std::fmt::Debug)] struct A { password: String }", &["A.password"])]
#[case::second_derive("#[derive(Clone)] #[derive(Debug)] struct A { password: String }", &["A.password"])]
#[case::last_word("#[derive(Debug)] struct A { new_api_key: String }", &["A.new_api_key"])]
#[case::bytes("#[derive(Debug)] struct A { csrf_secret: [u8; 32] }", &["A.csrf_secret"])]
#[case::inside("#[derive(Debug)] struct A<'a> { token: Option<&'a str> }", &["A.token"])]
#[case::only_field("#[derive(Debug)] struct AccessToken(String);", &["AccessToken.AccessToken"])]
#[case::variant("#[derive(Debug)] enum A { B { token: Vec<u8> } }", &["B.token"])]
#[case::in_a_function("fn a() { #[derive(Debug)] struct A { token: String } }", &["A.token"])]
#[case::hidden("#[derive(Debug)] struct A { password: Option<SecretString> }", &[])]
#[case::written_out("#[derive(Clone)] struct A { password: String }", &[])]
#[case::other_name("#[derive(Debug)] struct A { token_endpoint: String, password_file: String }", &[])]
#[case::number("#[derive(Debug)] struct A { has_token: bool }", &[])]
fn secrets_are_found(#[case] source: &str, #[case] expected: &[&str]) -> Result<()> {
    assert_eq!(shown_secrets(source)?, expected);
    Ok(())
}
