//! Macro classification, recursive exit evaluation, and argument/token counting for MOEM.

use super::tokens::{invocation_at, is_token_quoting, nested_invocations};
use super::walk::{Classified, MacroOpacityVisitor};
use super::{MacroCategory, MacroFinding};
use crate::metrics::assurance::macro_resolution::{
    DefId, MacroDef, MacroResolution, Origin, RuleScan,
};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::spanned::Spanned;

/// Nesting limit when following transcriber invocations into callees.
const MAX_EXPANSION_DEPTH: usize = 32;
/// Upper bound on callee evaluations per classified invocation.
const EXPANSION_BUDGET: usize = 10_000;

const STANDARD_LIBRARY_MACROS: &[&str] = &[
    "println",
    "eprintln",
    "print",
    "eprint",
    "format",
    "vec",
    "write",
    "writeln",
    "matches",
    "panic",
    "unreachable",
    "unimplemented",
    "todo",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "cfg",
    "env",
    "option_env",
    "include_str",
    "include_bytes",
    "concat",
    "stringify",
    "file",
    "line",
    "column",
    "module_path",
    "format_args",
    "asm",
    "global_asm",
];

fn custom_opacity_weight(token_count: usize, hidden_exits: usize) -> f64 {
    0.5 + (token_count as f64 / 20.0).min(3.0) + (hidden_exits as f64 * 2.0)
}

struct ExitCounts {
    hidden: usize,
    argument: usize,
}

fn build_custom_classified(
    macro_name: &str,
    token_count: usize,
    exits: ExitCounts,
    quoting: bool,
    origin: &str,
) -> Classified {
    let category = MacroCategory::ProceduralOrCustom;
    let opacity_weight = custom_opacity_weight(token_count, exits.hidden);
    Classified {
        category,
        token_count,
        hidden_exits: exits.hidden,
        argument_exits: exits.argument,
        ambiguous: false,
        quoting,
        opacity_weight,
        detail: format!(
            "{category} macro `{macro_name}!` ({origin}): {token_count} tokens, {} hidden exits, {} argument exits, opacity weight {opacity_weight:.2}",
            exits.hidden, exits.argument
        ),
    }
}

impl<'a> MacroOpacityVisitor<'a> {
    /// Records `mac`, then every invocation written inside its arguments as one in its own right.
    pub(super) fn record_macro(&mut self, mac: &syn::Macro) {
        let (file, record) = self.current_file();
        if !record {
            return;
        }
        let line = mac.path.span().start().line;
        let macro_name = macro_path_string(&mac.path);
        let fn_name = self
            .fn_stack
            .last()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());

        let c = self.classify_macro(&macro_name, mac);
        let finding = MacroFinding {
            path: self.file_path(file),
            line,
            fn_name,
            macro_name,
            category: c.category,
            token_count: c.token_count,
            hidden_exits: c.hidden_exits,
            argument_exits: c.argument_exits,
            ambiguous: c.ambiguous,
            opacity_weight: c.opacity_weight,
            detail: c.detail,
        };

        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.findings.push(finding);
        } else {
            self.state.accum[file].findings.push(finding);
        }

        if c.quoting {
            return;
        }
        let mut nested = Vec::new();
        nested_invocations(&mac.tokens, &mut nested);
        for tokens in nested {
            if let Ok(inner) = syn::parse2::<syn::Macro>(tokens) {
                self.record_macro(&inner);
            }
        }
    }

    fn classify_external_macro(
        &self,
        macro_name: &str,
        segs: &[String],
        token_count: usize,
        argument_exits: usize,
        quoting: bool,
    ) -> Classified {
        if is_standard_macro(segs) {
            return Classified {
                category: MacroCategory::StandardLibrary,
                token_count,
                hidden_exits: 0,
                argument_exits,
                ambiguous: false,
                quoting,
                opacity_weight: 0.0,
                detail: format!(
                    "standard library macro `{macro_name}!`: {token_count} tokens, {argument_exits} argument exits"
                ),
            };
        }
        if is_catalogue_exiting(segs, &self.config.exiting_macros) {
            return build_custom_classified(
                macro_name,
                token_count,
                ExitCounts {
                    hidden: 1,
                    argument: argument_exits,
                },
                quoting,
                "exiting-macro catalogue",
            );
        }
        if is_transparent_data_macro(segs, &self.config.transparent_data_macros) {
            return Classified {
                category: MacroCategory::StandardLibrary,
                token_count,
                hidden_exits: 0,
                argument_exits,
                ambiguous: false,
                quoting,
                opacity_weight: 0.0,
                detail: format!(
                    "transparent data macro `{macro_name}!`: {token_count} tokens, {argument_exits} argument exits"
                ),
            };
        }
        build_custom_classified(
            macro_name,
            token_count,
            ExitCounts {
                hidden: 0,
                argument: argument_exits,
            },
            quoting,
            "no local definition",
        )
    }

    fn classify_macro(&self, macro_name: &str, mac: &syn::Macro) -> Classified {
        let token_count = count_tokens(&mac.tokens);
        let segs = path_segments(&mac.path);
        let resolution = self.scope.resolve(
            &segs,
            mac.path.leading_colon.is_some(),
            None,
            &self.state.table,
        );
        let quoting = matches!(resolution, MacroResolution::External)
            && is_token_quoting(&segs, &self.config.token_quoting_macros);
        let argument_exits = if quoting {
            0
        } else {
            count_argument_exits(&mac.tokens)
        };

        match &resolution {
            MacroResolution::Local {
                defs,
                origin,
                cfg_dependent,
                ..
            } => {
                let mut budget = EXPANSION_BUDGET;
                let hidden =
                    self.resolution_exits(&resolution, &segs, false, &mut Vec::new(), &mut budget);
                let base = match origin {
                    Origin::Textual => "local macro_rules",
                    Origin::Path => "path-resolved macro_rules",
                };
                let origin_label = if *cfg_dependent {
                    format!(
                        "{base}; cfg-dependent: maximum over {} #[cfg] alternatives",
                        defs.len()
                    )
                } else {
                    base.to_string()
                };
                build_custom_classified(
                    macro_name,
                    token_count,
                    ExitCounts {
                        hidden,
                        argument: argument_exits,
                    },
                    quoting,
                    &origin_label,
                )
            }
            MacroResolution::Ambiguous => {
                let opacity_weight = custom_opacity_weight(token_count, 0);
                Classified {
                    category: MacroCategory::ProceduralOrCustom,
                    token_count,
                    hidden_exits: 0,
                    argument_exits,
                    ambiguous: true,
                    quoting,
                    opacity_weight,
                    detail: format!(
                        "ambiguous macro `{macro_name}!`: several ungated definitions reachable; {token_count} tokens, 0 hidden exits (unguessed), {argument_exits} argument exits, opacity weight {opacity_weight:.2}"
                    ),
                }
            }
            MacroResolution::External => self.classify_external_macro(
                macro_name,
                &segs,
                token_count,
                argument_exits,
                quoting,
            ),
        }
    }

    fn resolution_exits(
        &self,
        resolution: &MacroResolution,
        segs: &[String],
        in_loop: bool,
        stack: &mut Vec<DefId>,
        budget: &mut usize,
    ) -> usize {
        match resolution {
            MacroResolution::Local { defs, fallback, .. } => {
                let local = defs
                    .iter()
                    .map(|d| self.def_exits(d, in_loop, stack, budget))
                    .max()
                    .unwrap_or(0);
                let absent = fallback
                    .as_deref()
                    .map(|f| self.resolution_exits(f, segs, in_loop, stack, budget))
                    .unwrap_or(0);
                local.max(absent)
            }
            MacroResolution::Ambiguous => 0,
            MacroResolution::External => {
                if !is_standard_macro(segs)
                    && is_catalogue_exiting(segs, &self.config.exiting_macros)
                {
                    1
                } else {
                    0
                }
            }
        }
    }

    fn def_exits(
        &self,
        def: &MacroDef,
        in_loop: bool,
        stack: &mut Vec<DefId>,
        budget: &mut usize,
    ) -> usize {
        if stack.contains(&def.id) || stack.len() >= MAX_EXPANSION_DEPTH || *budget == 0 {
            return 0;
        }
        *budget -= 1;
        stack.push(def.id);
        let best = def
            .rules
            .iter()
            .map(|rule| self.rule_exits(rule, def.crate_root, in_loop, stack, budget))
            .max()
            .unwrap_or(0);
        stack.pop();
        best
    }

    fn rule_exits(
        &self,
        rule: &RuleScan,
        def_crate: usize,
        in_loop: bool,
        stack: &mut Vec<DefId>,
        budget: &mut usize,
    ) -> usize {
        let mut n = rule.direct.escaping;
        if !in_loop {
            n += rule.direct.loop_bound;
        }
        for call in &rule.calls {
            let resolved = self.scope.resolve(
                &call.segs,
                call.leading_colon,
                Some(def_crate),
                &self.state.table,
            );
            let local = matches!(resolved, MacroResolution::Local { .. });
            if call.quoted_args.is_some() && !local {
                continue;
            }
            n += self.resolution_exits(
                &resolved,
                &call.segs,
                in_loop || call.in_loop,
                stack,
                budget,
            );
            if let Some(args) = &call.quoted_args {
                n += self.rule_exits(args, def_crate, in_loop, stack, budget);
            }
        }
        n
    }
}

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|s| s.ident.unraw().to_string())
        .collect()
}

fn macro_path_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn is_standard_macro(segs: &[String]) -> bool {
    let Some((name, prefix)) = segs.split_last() else {
        return false;
    };
    STANDARD_LIBRARY_MACROS.contains(&name.as_str())
        && prefix
            .first()
            .is_none_or(|first| matches!(first.as_str(), "std" | "core" | "alloc"))
}

fn is_catalogue_exiting(segs: &[String], exiting_macros: &[String]) -> bool {
    let full_path = segs.join("::");
    exiting_macros.iter().any(|m| m == &full_path)
}

fn is_transparent_data_macro(segs: &[String], transparent: &[String]) -> bool {
    let full = segs.join("::");
    if transparent.iter().any(|t| t == &full) {
        return true;
    }
    matches!(segs, [krate, name] if matches!(krate.as_str(), "std" | "core" | "alloc")
        && transparent.iter().any(|t| t == name))
}

fn count_argument_exits(tokens: &TokenStream) -> usize {
    let mut exits = 0;
    count_arg_tt_recursive(tokens, &mut exits);
    exits
}

fn count_arg_tt_recursive(tokens: &TokenStream, exits: &mut usize) {
    let tts: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut i = 0;
    while i < tts.len() {
        if let Some((_, _, group_idx)) = invocation_at(&tts, i) {
            i = group_idx + 1;
            continue;
        }
        match &tts[i] {
            TokenTree::Group(group) => count_arg_tt_recursive(&group.stream(), exits),
            TokenTree::Ident(ident) => {
                let s = ident.to_string();
                if s == "return" || s == "break" || s == "continue" {
                    *exits += 1;
                }
            }
            TokenTree::Punct(punct) => {
                if punct.as_char() == '?' && is_argument_try(&tts, i) {
                    *exits += 1;
                }
            }
            TokenTree::Literal(_) => {}
        }
        i += 1;
    }
}

fn is_argument_try(tts: &[TokenTree], i: usize) -> bool {
    if i == 0 {
        return false;
    }
    if let TokenTree::Punct(prev_p) = &tts[i - 1] {
        if matches!(prev_p.as_char(), ',' | '(' | '=' | ':' | ';') {
            return false;
        }
    }
    if matches!(tts.get(i + 1), Some(TokenTree::Ident(next_id)) if next_id == "Sized") {
        return false;
    }
    if i >= 2 {
        if let (TokenTree::Punct(dollar), TokenTree::Group(paren_grp)) = (&tts[i - 2], &tts[i - 1])
        {
            if dollar.as_char() == '$' && paren_grp.delimiter() == Delimiter::Parenthesis {
                return false;
            }
        }
    }
    true
}

fn count_tokens(tokens: &TokenStream) -> usize {
    let mut count = 0;
    count_tokens_recursive(tokens, &mut count);
    count
}

fn count_tokens_recursive(tokens: &TokenStream, count: &mut usize) {
    for tt in tokens.clone() {
        *count += 1;
        if let TokenTree::Group(group) = tt {
            count_tokens_recursive(&group.stream(), count);
        }
    }
}
