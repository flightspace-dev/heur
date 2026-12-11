//! One construct per function, at a known source nesting depth.

#![allow(dead_code)]

pub fn single_for(items: &[u32]) -> u32 {
    let mut total = 0;
    for item in items {
        total += item;
    }
    total
}

pub fn single_while(mut n: u32) -> u32 {
    while n > 1 {
        n -= 1;
    }
    n
}

pub fn single_loop(mut n: u32) -> u32 {
    loop {
        n -= 1;
        if n == 0 {
            return n;
        }
    }
}

pub fn single_if(n: u32) -> u32 {
    if n > 1 {
        return 1;
    }
    0
}

pub fn nested_for_twice(rows: &[Vec<u32>]) -> u32 {
    let mut total = 0;
    for row in rows {
        for cell in row {
            total += cell;
        }
    }
    total
}

// These nested `if`s must remain visible through the lowered `for` wrappers.
pub fn ifs_inside_a_for(rows: &[u32]) -> u32 {
    for r in rows {
        if *r > 1 {
            if *r > 2 {
                if *r > 3 {
                    return 9;
                }
            }
        }
    }
    0
}

// Control for the same three `if`s inside a source `loop`.
pub fn ifs_inside_a_loop(mut n: u32) -> u32 {
    loop {
        if n > 1 {
            if n > 2 {
                if n > 3 {
                    return 9;
                }
            }
        }
        n += 1;
    }
}

/// The acceptance row named in the HE1008 round-2 brief, spelled out rather
/// than inferred. `ifs_inside_a_for` at depth 4 already pins `for` = 1 and
/// `if` = 1 by arithmetic, but the criterion we agreed was stated about this
/// shape, and a reader checking whether it was met should not have to do the
/// subtraction.
pub fn one_if_inside_a_for(rows: &[u32]) -> u32 {
    for r in rows {
        if *r > 1 {
            return 9;
        }
    }
    0
}

async fn g() -> u32 { 1 }

pub async fn one_await() -> u32 { g().await }

pub async fn if_await(w: bool) -> u32 {
    if w { g().await } else { 2 }
}

pub async fn nested_if_await(a: bool, b: bool, c: bool) -> u32 {
    if a { if b { if c { let _ = g().await; } } }
    0
}

pub fn if_try(w: bool, x: Result<u32, ()>) -> Result<u32, ()> {
    if w { return Ok(x?); }
    Ok(0)
}

pub fn if_println(w: bool) {
    if w { println!("hello"); }
}

pub fn async_block_if() -> impl std::future::Future<Output = u32> {
    async {
        if true { 1 } else { 2 }
    }
}

pub fn while_let_one(mut items: Vec<u32>) -> u32 {
    while let Some(value) = items.pop() { return value; }
    0
}

pub fn if_let_one(value: Option<u32>) -> u32 {
    if let Some(value) = value { value } else { 0 }
}

pub fn let_else_one(value: Option<u32>) -> u32 {
    let Some(value) = value else { return 0; };
    value
}

pub fn async_closure_if() -> impl AsyncFn(bool) -> u32 {
    async |w| { if w { 1 } else { 2 } }
}

pub fn let_try_one(x: Result<u32, ()>) -> Result<u32, ()> {
    let value = x?;
    Ok(value)
}

pub fn if_let_try(w: bool, x: Result<u32, ()>) -> Result<u32, ()> {
    if w { let value = x?; return Ok(value); }
    Ok(0)
}

pub fn flat_else_if_chain(x: u32) -> u32 {
    if x == 0 { 0 } else if x == 1 { 1 } else if x == 2 { 2 } else if x == 3 { 3 } else { 4 }
}

pub fn five_nested_ifs(x: u32) -> u32 {
    if x > 0 { if x > 1 { if x > 2 { if x > 3 { if x > 4 { return 5; } } } } }
    0
}

pub fn else_block_with_siblings(x: u32) -> u32 {
    if x == 0 { 0 } else {
        let next = x + 1;
        if next == 2 { 2 } else { 3 }
    }
}

pub fn else_block_with_only_if(x: u32) {
    if x == 0 {} else { if x == 1 {}; }
}

pub fn else_if_let_chain(x: Option<u32>) -> u32 {
    if let Some(0) = x { 0 } else if let Some(1) = x { 1 } else if let Some(2) = x { 2 } else { 3 }
}

pub fn chain_in_match_arm(x: u32) -> u32 {
    match x {
        0 => if x == 0 { 0 } else if x == 1 { 1 } else if x == 2 { 2 } else { 3 },
        _ => 4,
    }
}

pub fn chain_in_closure(x: u32) -> u32 {
    let f = || if x == 0 { 0 } else if x == 1 { 1 } else { 2 };
    f()
}
