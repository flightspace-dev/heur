#![allow(dead_code)]
trait One {
    fn value(&self) -> i32;
}
struct A;
impl One for A {
    fn value(&self) -> i32 {
        1
    }
}

trait Two {
    fn value(&self) -> i32;
}
struct B;
impl Two for A {
    fn value(&self) -> i32 {
        1
    }
}
impl Two for B {
    fn value(&self) -> i32 {
        2
    }
}

trait Dynamic {
    fn value(&self) -> i32;
}
impl Dynamic for A {
    fn value(&self) -> i32 {
        1
    }
}
fn use_dynamic(_: &dyn Dynamic) {}

trait NestedDynamic {}
impl NestedDynamic for A {}
type DynamicAlias = Option<Box<dyn NestedDynamic>>;
struct DynamicField {
    value: std::sync::Arc<dyn NestedDynamic>,
}
fn return_dynamic() -> Option<Box<dyn NestedDynamic>> {
    None
}

trait ImplMethodDynamic {}
impl ImplMethodDynamic for A {}
impl A {
    fn takes_dynamic(&self, _: &dyn ImplMethodDynamic) {}
}

trait TestImported {}
impl TestImported for A {}
trait TestBare {}
impl TestBare for A {}
#[cfg(test)]
impl TestBare for B {}
#[cfg(test)]
mod imported_tests {
    use super::TestImported;
    struct Fake;
    impl TestImported for Fake {}
}

trait TestGlob {}
impl TestGlob for A {}
#[cfg(test)]
mod glob_tests {
    use super::*;
    struct Fake;
    impl TestGlob for Fake {}
}

trait TestAlias {}
impl TestAlias for A {}
#[cfg(test)]
mod alias_tests {
    use super::TestAlias as ImportedTrait;
    struct Fake;
    impl ImportedTrait for Fake {}
}

trait ForeignExtension {}
impl ForeignExtension for Result<i32, ()> {}
trait LocalControl {}
impl LocalControl for A {}

trait BoxLocal {}
impl BoxLocal for Box<A> {}
trait ArcLocal {}
impl ArcLocal for std::sync::Arc<A> {}
trait RcLocal {}
impl RcLocal for std::rc::Rc<A> {}
trait PinBoxLocal {}
impl PinBoxLocal for std::pin::Pin<Box<A>> {}
trait ResultLocal {}
impl ResultLocal for Result<A, ()> {}
trait OptionLocal {}
impl OptionLocal for Option<A> {}

trait Bound {
    fn value(&self) -> i32;
}
impl Bound for A {
    fn value(&self) -> i32 {
        1
    }
}
fn use_bound<T: Bound>(_: T) {}

trait TestDouble {
    fn value(&self) -> i32;
}
impl TestDouble for A {
    fn value(&self) -> i32 {
        1
    }
}
#[cfg(test)]
mod tests {
    struct Fake;
    impl super::TestDouble for Fake {
        fn value(&self) -> i32 {
            2
        }
    }
}

fn target(x: i32, y: i32) -> i32 {
    x + y
}
fn wrapper(x: i32, y: i32) -> i32 {
    target(x, y)
}
#[deprecated]
fn deprecated_wrapper(x: i32, y: i32) -> i32 {
    target(x, y)
}
fn reordered(x: i32, y: i32) -> i32 {
    target(y, x)
}
fn changed(x: i32, y: i32) -> i32 {
    target(x, y) + 1
}
pub fn public_target(x: i32) -> i32 {
    x
}
pub fn public_wrapper(x: i32) -> i32 {
    public_target(x)
}
fn narrow_wrapper(x: i32) -> i32 {
    public_target(x)
}
fn generic_target<T>(x: T) -> T {
    x
}
fn generic_wrapper<T>(x: T) -> T {
    generic_target(x)
}
struct Field {
    inner: A,
}
impl Field {
    fn value(&self) -> i32 {
        One::value(&self.inner)
    }
}
struct Newtype(A);
impl Newtype {
    fn value(&self) -> i32 {
        One::value(&self.0)
    }
}

#[cfg(test)]
mod test_only {
    trait WithDouble {}
    struct Real;
    struct Fake;
    impl WithDouble for Real {}
    impl WithDouble for Fake {}
}

struct Method;
impl Method {
    fn target(&self, x: i32) -> i32 {
        x
    }
    fn wrapper(&self, x: i32) -> i32 {
        self.target(x)
    }
}
fn private_target(x: i32) -> i32 {
    x
}
pub fn public_facade(x: i32) -> i32 {
    private_target(x)
}

fn external_callee(x: i32) -> i32 {
    std::convert::identity(x)
}

trait Required {
    fn delegate(&self, x: i32) -> i32;
}
impl Required for Method {
    fn delegate(&self, x: i32) -> i32 {
        self.target(x)
    }
}
impl Required for A {
    fn delegate(&self, x: i32) -> i32 {
        x
    }
}

pub(crate) fn crate_target(x: i32) -> i32 {
    x
}
pub fn public_over_crate(x: i32) -> i32 {
    crate_target(x)
}
pub(crate) fn crate_over_public(x: i32) -> i32 {
    public_target(x)
}
fn private_over_crate(x: i32) -> i32 {
    crate_target(x)
}
pub(crate) fn crate_over_private(x: i32) -> i32 {
    private_target(x)
}

pub trait ExportedRootTrait {}
impl ExportedRootTrait for A {}

pub(crate) trait CrateVisibleTrait {}
impl CrateVisibleTrait for A {}

mod private_mod {
    use super::A;

    pub trait UnexportedTrait {}
    impl UnexportedTrait for A {}
}
