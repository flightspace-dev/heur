use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, ItemFn};

/// Put the source body beneath two closure bodies, mirroring attribute
/// macros that adapt a user async method through multiple generated layers.
#[proc_macro_attribute]
pub fn two_closure_layers(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut function = parse_macro_input!(item as ItemFn);
    let source_body = function.block;
    let syn::ReturnType::Type(_, output) = function.sig.output.clone() else {
        return syn::Error::new_spanned(function.sig, "fixture function needs an explicit return")
            .into_compile_error()
            .into();
    };
    function.sig.output = syn::parse_quote!(
        -> ::std::pin::Pin<Box<dyn ::std::future::Future<Output = #output>>>
    );
    function.block = Box::new(syn::parse_quote!({
        Box::pin(async move {
            let outer = || {
                let inner = || #source_body;
                inner()
            };
            outer()
        })
    }));
    quote!(#function).into()
}
