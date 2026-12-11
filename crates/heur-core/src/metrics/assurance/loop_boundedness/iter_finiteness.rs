use super::env::{
    conjuncts_bind_ident, receiver_key, root_ident_of_key, BindingClass, BindingEnv,
    IterFiniteness, WhileCondScope,
};
use super::expr_bounds::{expr_contains_await, is_stream_or_channel, unwrap_parens};
use super::target_mutation::{block_mutates_target, ArgEscapePolicy, TargetMethodPolicy};

fn first_generic_type_arg(args: &syn::PathArguments) -> Option<&syn::Type> {
    let syn::PathArguments::AngleBracketed(ab) = args else {
        return None;
    };
    ab.args.iter().find_map(|arg| match arg {
        syn::GenericArgument::Type(ty) => Some(ty),
        _ => None,
    })
}

fn is_known_finite_container_type_name(name: &str) -> bool {
    matches!(
        name,
        "Vec"
            | "VecDeque"
            | "HashMap"
            | "BTreeMap"
            | "HashSet"
            | "BTreeSet"
            | "LinkedList"
            | "BinaryHeap"
            | "Option"
            | "Result"
            | "SmallVec"
            | "IndexMap"
            | "IndexSet"
    )
}

pub(super) fn classify_type_binding(ty: &syn::Type) -> BindingClass {
    match ty {
        syn::Type::Reference(r) => classify_type_binding(&r.elem),
        syn::Type::Paren(p) => classify_type_binding(&p.elem),
        syn::Type::Group(g) => classify_type_binding(&g.elem),
        syn::Type::Slice(_) | syn::Type::Array(_) => BindingClass::FiniteContainer,
        syn::Type::ImplTrait(_) | syn::Type::TraitObject(_) => {
            BindingClass::Iter(IterFiniteness::Unknown)
        }
        syn::Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return BindingClass::Iter(IterFiniteness::Unknown);
            };
            let name = last.ident.to_string();
            if name == "Box" {
                return first_generic_type_arg(&last.arguments)
                    .map(classify_type_binding)
                    .unwrap_or(BindingClass::Iter(IterFiniteness::Unknown));
            }
            if is_known_finite_container_type_name(&name) {
                return BindingClass::FiniteContainer;
            }
            BindingClass::Iter(classify_iter_type(ty))
        }
        _ => BindingClass::Iter(classify_iter_type(ty)),
    }
}

fn is_finite_container_call(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(p) = unwrap_parens(&call.func) else {
        return false;
    };
    let segs: Vec<String> = p
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let Some(last) = segs.last() else {
        return false;
    };
    if matches!(last.as_str(), "Some" | "Ok" | "Err") {
        return true;
    }
    segs.len() >= 2
        && is_known_finite_container_type_name(&segs[segs.len() - 2])
        && matches!(
            last.as_str(),
            "new" | "from" | "with_capacity" | "default" | "from_iter"
        )
}

fn is_finite_container_method(mc: &syn::ExprMethodCall, env: &BindingEnv) -> bool {
    let m = mc.method.to_string();
    if matches!(
        m.as_str(),
        "to_vec" | "into_vec" | "as_slice" | "as_mut_slice" | "as_bytes"
    ) {
        return true;
    }
    if m == "clone" {
        return is_known_finite_container_expr(&mc.receiver, env);
    }
    if m == "collect" {
        return mc
            .turbofish
            .as_ref()
            .and_then(|tf| {
                tf.args.iter().find_map(|arg| match arg {
                    syn::GenericArgument::Type(ty) => Some(ty),
                    _ => None,
                })
            })
            .is_some_and(|ty| classify_type_binding(ty) == BindingClass::FiniteContainer);
    }
    false
}

fn is_known_finite_container_expr(expr: &syn::Expr, env: &BindingEnv) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Reference(r) => is_known_finite_container_expr(&r.expr, env),
        syn::Expr::Array(_) | syn::Expr::Repeat(_) => true,
        syn::Expr::Macro(m) => m.mac.path.segments.last().is_some_and(|s| s.ident == "vec"),
        syn::Expr::Path(p) => {
            if let Some(id) = p.path.get_ident() {
                let s = id.to_string();
                if s == "None" {
                    return true;
                }
                return env.get_class(&s) == BindingClass::FiniteContainer;
            }
            p.path.segments.last().is_some_and(|s| s.ident == "None")
        }
        syn::Expr::Call(call) => is_finite_container_call(call),
        syn::Expr::MethodCall(mc) => is_finite_container_method(mc, env),
        _ => false,
    }
}

pub(super) fn classify_expr_binding(expr: &syn::Expr, env: &BindingEnv) -> BindingClass {
    if is_known_finite_container_expr(expr, env) {
        return BindingClass::FiniteContainer;
    }
    BindingClass::Iter(classify_iter_expr(expr, env))
}

fn is_finite_iter_type_name(name: &str) -> bool {
    matches!(
        name,
        "Rows"
            | "MappedRows"
            | "Cursor"
            | "Chars"
            | "CharIndices"
            | "Bytes"
            | "Lines"
            | "Split"
            | "RSplit"
            | "SplitN"
            | "RSplitN"
            | "SplitInclusive"
            | "SplitTerminator"
            | "RSplitTerminator"
            | "SplitWhitespace"
            | "SplitAsciiWhitespace"
            | "Windows"
            | "Chunks"
            | "ChunksMut"
            | "ChunksExact"
            | "ChunksExactMut"
            | "RChunks"
            | "RChunksMut"
            | "RChunksExact"
            | "RChunksExactMut"
            | "Keys"
            | "Values"
            | "ValuesMut"
            | "Drain"
            | "IntoIter"
            | "Iter"
            | "IterMut"
            | "Take"
            | "Range"
            | "RangeInclusive"
            | "RangeTo"
            | "RangeToInclusive"
            | "ReadDir"
            | "Entries"
            | "Once"
            | "OnceWith"
            | "Empty"
            | "RepeatN"
    )
}

fn classify_iter_type(ty: &syn::Type) -> IterFiniteness {
    match ty {
        syn::Type::Reference(r) => classify_iter_type(&r.elem),
        syn::Type::Paren(p) => classify_iter_type(&p.elem),
        syn::Type::Group(g) => classify_iter_type(&g.elem),
        syn::Type::ImplTrait(_) | syn::Type::TraitObject(_) => IterFiniteness::Unknown,
        syn::Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return IterFiniteness::Unknown;
            };
            let name = last.ident.to_string();
            if matches!(
                name.as_str(),
                "Repeat"
                    | "RepeatWith"
                    | "FromFn"
                    | "Successors"
                    | "Cycle"
                    | "RangeFrom"
                    | "RangeFull"
            ) {
                return IterFiniteness::Infinite;
            }
            if matches!(name.as_str(), "Peekable" | "Box") {
                return first_generic_type_arg(&last.arguments)
                    .map(classify_iter_type)
                    .unwrap_or(IterFiniteness::Unknown);
            }
            if is_finite_iter_type_name(&name) {
                IterFiniteness::Finite
            } else {
                IterFiniteness::Unknown
            }
        }
        _ => IterFiniteness::Unknown,
    }
}

fn classify_iter_call(call: &syn::ExprCall) -> IterFiniteness {
    let syn::Expr::Path(p) = unwrap_parens(&call.func) else {
        return IterFiniteness::Unknown;
    };
    let Some(last) = p.path.segments.last() else {
        return IterFiniteness::Unknown;
    };
    match last.ident.to_string().as_str() {
        "repeat" | "repeat_with" | "from_fn" | "successors" => IterFiniteness::Infinite,
        "once" | "once_with" | "empty" | "repeat_n" => IterFiniteness::Finite,
        _ => IterFiniteness::Unknown,
    }
}

fn is_finite_iter_constructor_method(method: &str) -> bool {
    matches!(
        method,
        "chars"
            | "char_indices"
            | "bytes"
            | "lines"
            | "encode_utf16"
            | "split"
            | "rsplit"
            | "split_once"
            | "splitn"
            | "rsplitn"
            | "split_inclusive"
            | "split_terminator"
            | "rsplit_terminator"
            | "split_whitespace"
            | "split_ascii_whitespace"
            | "matches"
            | "rmatches"
            | "match_indices"
            | "rmatch_indices"
            | "windows"
            | "chunks"
            | "chunks_mut"
            | "chunks_exact"
            | "chunks_exact_mut"
            | "rchunks"
            | "rchunks_mut"
            | "rchunks_exact"
            | "rchunks_exact_mut"
            | "array_chunks"
            | "keys"
            | "values"
            | "values_mut"
            | "entries"
            | "read_dir"
            | "query"
            | "query_map"
            | "query_and_then"
    )
}

fn classify_iter_method_call(mc: &syn::ExprMethodCall, env: &BindingEnv) -> IterFiniteness {
    let m = mc.method.to_string();
    match m.as_str() {
        // Explicitly unbounded adapter (unless wrapped in an outer `.take(n)`).
        "cycle" => IterFiniteness::Infinite,
        // Explicitly bounding adapters.
        "take" | "drain" => IterFiniteness::Finite,
        // Wrapper unwrapping and finiteness-preserving adapters.
        // (`flat_map` and `flatten` are excluded because inner iterators may be infinite.)
        "unwrap" | "expect" | "ok" | "transpose" | "map" | "filter" | "filter_map"
        | "enumerate" | "rev" | "peekable" | "copied" | "cloned" | "fuse" | "skip"
        | "skip_while" | "take_while" | "step_by" | "inspect" | "by_ref" | "map_while" => {
            classify_iter_expr(&mc.receiver, env)
        }
        // Container iterator constructors: finite unless called on an infinite iterator or stream/channel.
        "iter" | "iter_mut" | "into_values" | "into_keys" => {
            match classify_expr_binding(&mc.receiver, env) {
                BindingClass::Iter(IterFiniteness::Infinite) => IterFiniteness::Infinite,
                BindingClass::FiniteContainer | BindingClass::Iter(IterFiniteness::Finite) => {
                    IterFiniteness::Finite
                }
                BindingClass::Iter(IterFiniteness::Unknown) => {
                    if is_stream_or_channel(&mc.receiver) {
                        IterFiniteness::Unknown
                    } else {
                        IterFiniteness::Finite
                    }
                }
            }
        }
        // `.into_iter()` is finite ONLY when the receiver is provably a known finite
        // container/collection/range/iterator; opaque `impl Iterator` / `impl IntoIterator`
        // MUST remain Unknown.
        "into_iter" => match classify_expr_binding(&mc.receiver, env) {
            BindingClass::FiniteContainer | BindingClass::Iter(IterFiniteness::Finite) => {
                IterFiniteness::Finite
            }
            BindingClass::Iter(IterFiniteness::Infinite) => IterFiniteness::Infinite,
            BindingClass::Iter(IterFiniteness::Unknown) => IterFiniteness::Unknown,
        },
        "zip" => combine_binary_finiteness(mc, env, IterCombineMode::Zip),
        "chain" => combine_binary_finiteness(mc, env, IterCombineMode::Chain),
        other if is_finite_iter_constructor_method(other) => IterFiniteness::Finite,
        _ => IterFiniteness::Unknown,
    }
}

enum IterCombineMode {
    Zip,
    Chain,
}

fn combine_binary_finiteness(
    mc: &syn::ExprMethodCall,
    env: &BindingEnv,
    mode: IterCombineMode,
) -> IterFiniteness {
    let left = classify_iter_expr(&mc.receiver, env);
    let right = mc
        .args
        .first()
        .map(|a| classify_iter_expr(a, env))
        .unwrap_or(IterFiniteness::Unknown);
    match mode {
        IterCombineMode::Zip => {
            if left == IterFiniteness::Finite || right == IterFiniteness::Finite {
                IterFiniteness::Finite
            } else if left == IterFiniteness::Infinite && right == IterFiniteness::Infinite {
                IterFiniteness::Infinite
            } else {
                IterFiniteness::Unknown
            }
        }
        IterCombineMode::Chain => {
            if left == IterFiniteness::Finite && right == IterFiniteness::Finite {
                IterFiniteness::Finite
            } else if left == IterFiniteness::Infinite || right == IterFiniteness::Infinite {
                IterFiniteness::Infinite
            } else {
                IterFiniteness::Unknown
            }
        }
    }
}

fn classify_iter_expr(expr: &syn::Expr, env: &BindingEnv) -> IterFiniteness {
    match unwrap_parens(expr) {
        syn::Expr::Try(t) => classify_iter_expr(&t.expr, env),
        syn::Expr::Reference(r) => classify_iter_expr(&r.expr, env),
        syn::Expr::Range(r) => {
            if r.end.is_some() {
                IterFiniteness::Finite
            } else {
                IterFiniteness::Infinite
            }
        }
        syn::Expr::Call(call) => classify_iter_call(call),
        syn::Expr::MethodCall(mc) => classify_iter_method_call(mc, env),
        syn::Expr::Path(p) => p
            .path
            .get_ident()
            .map(|id| env.get(&id.to_string()))
            .unwrap_or(IterFiniteness::Unknown),
        _ => IterFiniteness::Unknown,
    }
}

fn is_cursor_drain_method(name: &str) -> bool {
    matches!(
        name,
        "next_key"
            | "next_key_seed"
            | "next_value"
            | "next_value_seed"
            | "next_entry"
            | "next_entry_seed"
            | "next_element"
            | "next_element_seed"
            | "next_row"
            | "next_record"
            | "next_line"
            | "next_chunk"
            | "next_token"
    )
}

fn check_cursor_drain(
    mc: &syn::ExprMethodCall,
    name: String,
    earlier_conjuncts: &[&syn::Expr],
    body: &syn::Block,
    cond_scope: &WhileCondScope<'_>,
) -> Option<String> {
    if let Some(recv) = receiver_key(&mc.receiver) {
        if conjuncts_bind_ident(earlier_conjuncts, root_ident_of_key(&recv))
            || block_mutates_target(
                body,
                &recv,
                TargetMethodPolicy::CursorVisitor,
                ArgEscapePolicy::Flag,
                cond_scope,
            )
        {
            return None;
        }
    }
    Some(name)
}

fn check_iter_next_drain(
    mc: &syn::ExprMethodCall,
    name: String,
    earlier_conjuncts: &[&syn::Expr],
    body: &syn::Block,
    env: &BindingEnv,
    cond_scope: &WhileCondScope<'_>,
) -> Option<String> {
    let recv = receiver_key(&mc.receiver)?;
    if conjuncts_bind_ident(earlier_conjuncts, root_ident_of_key(&recv)) {
        return None;
    }
    if env.get(&recv) != IterFiniteness::Finite {
        return None;
    }
    if block_mutates_target(
        body,
        &recv,
        TargetMethodPolicy::Iterator,
        ArgEscapePolicy::Flag,
        cond_scope,
    ) {
        return None;
    }
    Some(name)
}

pub(super) fn extract_finite_iterator_drain(
    cond: &syn::Expr,
    earlier_conjuncts: &[&syn::Expr],
    body: &syn::Block,
    env: &BindingEnv,
    cond_scope: &WhileCondScope<'_>,
) -> Option<String> {
    let syn::Expr::Let(expr_let) = unwrap_parens(cond) else {
        return None;
    };
    // Async streams (`stream.next().await`) are unbounded and handled separately.
    if expr_contains_await(&expr_let.expr) {
        return None;
    }
    let mut cur = unwrap_parens(&expr_let.expr);
    loop {
        match cur {
            syn::Expr::Try(t) => cur = unwrap_parens(&t.expr),
            syn::Expr::MethodCall(mc) => {
                let name = mc.method.to_string();
                if matches!(name.as_str(), "transpose" | "ok") {
                    cur = unwrap_parens(&mc.receiver);
                    continue;
                }
                if is_cursor_drain_method(&name) {
                    return check_cursor_drain(mc, name, earlier_conjuncts, body, cond_scope);
                }
                if matches!(
                    name.as_str(),
                    "next" | "next_back" | "next_if" | "next_if_eq"
                ) {
                    return check_iter_next_drain(
                        mc,
                        name,
                        earlier_conjuncts,
                        body,
                        env,
                        cond_scope,
                    );
                }
                return None;
            }
            _ => return None,
        }
    }
}
