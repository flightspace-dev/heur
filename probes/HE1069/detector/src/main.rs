//! Throwaway syntax front-end for B: enumerate collapse candidates for semantic review.
//! No project paths, receiver names, query names, or domain concepts are matched.
use quote::ToTokens;
use std::path::{Path, PathBuf};
use syn::visit::Visit;

fn last(path: &syn::Path, name: &str) -> bool {
    path.segments.last().is_some_and(|s| s.ident == name)
}
fn variant(pat: &syn::Pat, name: &str) -> bool {
    match pat {
        syn::Pat::TupleStruct(p) => last(&p.path, name),
        syn::Pat::Or(p) => p.cases.iter().any(|p| variant(p, name)),
        syn::Pat::Paren(p) => variant(&p.pat, name),
        _ => false,
    }
}
fn excluded(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg") && a.meta.to_token_stream().to_string() == "cfg (test)")
    })
}
// A conservative syntactic rejection only: error construction, panic,
// or logging means this front-end cannot call a fallback silent.
fn observable(expr: &syn::Expr) -> bool {
    struct Observer(bool);
    impl<'a> Visit<'a> for Observer {
        fn visit_expr_call(&mut self, e: &'a syn::ExprCall) {
            if matches!(&*e.func, syn::Expr::Path(p) if last(&p.path, "Err")) {
                self.0 = true;
            }
            syn::visit::visit_expr_call(self, e);
        }
        fn visit_macro(&mut self, m: &'a syn::Macro) {
            if [
                "warn",
                "error",
                "info",
                "debug",
                "trace",
                "eprintln",
                "println",
                "panic",
                "unreachable",
                "bail",
            ]
            .iter()
            .any(|n| last(&m.path, n))
            {
                self.0 = true;
            }
        }
    }
    let mut v = Observer(false);
    v.visit_expr(expr);
    v.0
}
struct Detector<'a> {
    path: &'a str,
    owner: String,
    candidates: Vec<serde_json::Value>,
}
impl Detector<'_> {
    fn record(&mut self, shape: &str, span: proc_macro2::Span, producer: &syn::Expr) {
        self.candidates.push(serde_json::json!({
            "path": self.path, "line": span.start().line, "column": span.start().column + 1,
            "owner": self.owner, "shape": shape,
            "producer": producer.to_token_stream().to_string()
        }));
    }
}
impl<'a> Visit<'a> for Detector<'_> {
    fn visit_item_mod(&mut self, n: &'a syn::ItemMod) {
        if !excluded(&n.attrs) {
            syn::visit::visit_item_mod(self, n);
        }
    }
    fn visit_item_fn(&mut self, n: &'a syn::ItemFn) {
        if excluded(&n.attrs) {
            return;
        }
        let saved = std::mem::replace(&mut self.owner, n.sig.ident.to_string());
        syn::visit::visit_item_fn(self, n);
        self.owner = saved;
    }
    fn visit_impl_item_fn(&mut self, n: &'a syn::ImplItemFn) {
        if excluded(&n.attrs) {
            return;
        }
        let saved = std::mem::replace(&mut self.owner, n.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, n);
        self.owner = saved;
    }
    fn visit_trait_item_fn(&mut self, n: &'a syn::TraitItemFn) {
        if excluded(&n.attrs) {
            return;
        }
        let saved = std::mem::replace(&mut self.owner, n.sig.ident.to_string());
        syn::visit::visit_trait_item_fn(self, n);
        self.owner = saved;
    }
    fn visit_expr_method_call(&mut self, n: &'a syn::ExprMethodCall) {
        if n.method == "ok" && n.args.is_empty() {
            self.record("ok", n.method.span(), &n.receiver);
        }
        syn::visit::visit_expr_method_call(self, n);
    }
    fn visit_expr_if(&mut self, n: &'a syn::ExprIf) {
        if let syn::Expr::Let(l) = &*n.cond {
            if variant(&l.pat, "Ok") && n.else_branch.as_ref().is_none_or(|(_, e)| !observable(e)) {
                self.record("if_ok", n.if_token.span, &l.expr);
            }
        }
        syn::visit::visit_expr_if(self, n);
    }
    fn visit_local(&mut self, n: &'a syn::Local) {
        if variant(&n.pat, "Ok") {
            if let Some(init) = &n.init {
                if init.diverge.as_ref().is_some_and(|(_, e)| !observable(e)) {
                    self.record("let_ok_else", n.let_token.span, &init.expr);
                }
            }
        }
        syn::visit::visit_local(self, n);
    }
    fn visit_expr_match(&mut self, n: &'a syn::ExprMatch) {
        let success = n.arms.iter().any(|a| variant(&a.pat, "Ok"));
        let fallback = n
            .arms
            .iter()
            .any(|a| matches!(a.pat, syn::Pat::Wild(_)) || variant(&a.pat, "Err"));
        let silent = n
            .arms
            .iter()
            .filter(|a| !variant(&a.pat, "Ok"))
            .all(|a| !observable(&a.body));
        if success && fallback && silent {
            self.record("match_ok_fallback", n.match_token.span, &n.expr);
        }
        syn::visit::visit_expr_match(self, n);
    }
}
fn files(root: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if root.is_file() {
        if root.extension().is_some_and(|e| e == "rs") {
            out.push(root.into());
        }
        return Ok(());
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        if ["target", ".git"].iter().any(|n| entry.file_name() == *n) {
            continue;
        }
        files(&entry.path(), out)?;
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut paths = Vec::new();
    for arg in std::env::args().skip(1) {
        files(Path::new(&arg), &mut paths)?;
    }
    paths.sort();
    let mut all = Vec::new();
    for path in &paths {
        let path_str = path.to_string_lossy();
        let file = syn::parse_file(&std::fs::read_to_string(path)?)?;
        let mut d = Detector {
            path: &path_str,
            owner: "<item>".into(),
            candidates: Vec::new(),
        };
        d.visit_file(&file);
        all.extend(d.candidates);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"parsed_files": paths.len(), "candidates": all})
        )?
    );
    Ok(())
}
