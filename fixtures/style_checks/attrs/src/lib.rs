//! Minimal attribute expansion probes: preserve the source attribute in the macro backtrace.
extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro_attribute]
pub fn ctor(_: TokenStream, item: TokenStream) -> TokenStream { item }
#[proc_macro_attribute]
pub fn dtor(_: TokenStream, item: TokenStream) -> TokenStream { item }
#[proc_macro_attribute]
pub fn distributed_slice(_: TokenStream, item: TokenStream) -> TokenStream { item }
