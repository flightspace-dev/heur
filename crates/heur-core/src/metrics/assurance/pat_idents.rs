//! Shared helper for collecting bound identifier names from `syn::Pat` trees.

/// Recursively collect every bound identifier name in `pat` into `out`.
pub(super) fn collect_pat_idents(pat: &syn::Pat, out: &mut impl Extend<String>) {
    match pat {
        syn::Pat::Ident(pi) => {
            out.extend(std::iter::once(pi.ident.to_string()));
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        syn::Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_idents(case, out);
            }
        }
        syn::Pat::Paren(pp) => collect_pat_idents(&pp.pat, out),
        syn::Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        syn::Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_pat_idents(elem, out);
            }
        }
        syn::Pat::Struct(ps) => {
            for field in &ps.fields {
                collect_pat_idents(&field.pat, out);
            }
        }
        syn::Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_idents(elem, out);
            }
        }
        syn::Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_pat_idents(elem, out);
            }
        }
        syn::Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        _ => {}
    }
}
