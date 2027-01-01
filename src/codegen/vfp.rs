//! lowers VFPv2 to C following `zakuro-cpu`'s VFP
//! singles as f32 and doubles as f64 rounding once, results flushed to zero when fpscr asks

use std::fmt::Write;

use super::hoist::{Covered, address, read, write};
use super::{Scope, words};

macro_rules! emit {
    ($out:expr, $($arg:tt)*) => {
        writeln!($out, $($arg)*).unwrap()
    };
}

fn interpret(out: &mut String, scope: &Scope, a: u32, op: u32) -> bool {
    emit!(out, "    INTERPRET({}, 0x{op:08X}u);", scope.at(a));
    scope.interpreted.borrow_mut().push(a);
    true
}

fn sreg(vd: u32, extra: bool) -> u32 {
    ((vd << 1) | extra as u32) & 31
}

fn dreg(vd: u32, extra: bool) -> u32 {
    ((extra as u32) << 4) | vd
}

/// a reg of either size as C, doubles take the two singles at 2N
fn get(double: bool, register: u32) -> String {
    if double { format!("vfp_d(ctx, {})", register & 15) } else { format!("vfp_s(ctx, {register})") }
}

fn set(double: bool, register: u32, value: &str) -> String {
    if double { format!("vfp_set_d(ctx, {}, {value});", register & 15) } else { format!("vfp_set_s(ctx, {register}, {value});") }
}

/// writes body, or the loop over a short vector when fpscr says so (only a dest past the first bank can)
/// operation numbers the math like vfp_apply does, regs are d, n and m
fn scalar(out: &mut String, double: bool, operation: u32, registers: (u32, u32, u32), body: &str) -> bool {
    let (d, n, m) = registers;
    let bank = if double { 4 } else { 8 };
    if d < bank {
        emit!(out, "    {{ {body} }}");
    } else {
        emit!(
            out,
            "    if (UNLIKELY(*ctx->fpscr & FPSCR_LEN)) vfp_vector(ctx, {operation}, {}, {d}, {n}, {m}); else {{ {body} }}",
            double as u8
        );
    }
    true
}

/// cdp space of coprocs 10 and 11, the math, unary ops, compares and conversions
pub fn data_processing(out: &mut String, scope: &Scope, a: u32, op: u32) -> bool {
    let coprocessor = (op >> 8) & 0xF;
    if coprocessor != 10 && coprocessor != 11 {
        return interpret(out, scope, a, op);
    }
    let double = coprocessor == 11;
    let (vd, vn, vm) = ((op >> 12) & 0xF, (op >> 16) & 0xF, op & 0xF);
    let (d_bit, n_bit, m_bit) = (op & (1 << 22) != 0, op & (1 << 7) != 0, op & (1 << 5) != 0);
    let (rd, rn, rm) = if double {
        (dreg(vd, d_bit), dreg(vn, n_bit), dreg(vm, m_bit))
    } else {
        (sreg(vd, d_bit), sreg(vn, n_bit), sreg(vm, m_bit))
    };
    let negate = op & (1 << 6) != 0;
    let (operation, expression) = match ((op >> 20) & 0b1011, negate) {
        (0b0000, false) => (0, "acc + a * b"),
        (0b0000, true) => (1, "acc - a * b"),
        (0b0001, false) => (2, "-acc + a * b"),
        (0b0001, true) => (3, "-acc - a * b"),
        (0b0010, false) => (4, "a * b"),
        (0b0010, true) => (5, "-(a * b)"),
        (0b0011, false) => (6, "a + b"),
        (0b0011, true) => (7, "a - b"),
        (0b1000, false) => (8, "a / b"),
        (0b1011, true) => return extension(out, scope, a, op, double, rd, rm),
        _ => return interpret(out, scope, a, op),
    };
    // a vector runs its operand m as a scalar when m is in the first bank, only matters to the interpreter
    let kind = if double { "double" } else { "float" };
    let body = format!(
        "{kind} a = {}, b = {}, acc = {}; {}",
        get(double, rn),
        get(double, rm),
        get(double, rd),
        set(double, rd, expression)
    );
    scalar(out, double, operation, (rd, rn, rm), &body)
}

fn extension(out: &mut String, scope: &Scope, a: u32, op: u32, double: bool, rd: u32, rm: u32) -> bool {
    let top = op & (1 << 7) != 0;
    match ((op >> 16) & 0xF, top) {
        // vmov, vabs, vneg and vsqrt, moves and sign ops leave bits untouched
        // even a double's, which can be two singles reading as a subnormal
        (0b0000 | 0b0001, _) => {
            let second = (op >> 16) & 1 != 0;
            let body = if double {
                let (d, m) = (2 * (rd & 15), 2 * (rm & 15));
                let high = match (second, top) {
                    (false, false) => format!("ctx->vfp[{}]", m + 1),
                    (false, true) => format!("ctx->vfp[{}] & 0x7FFFFFFFu", m + 1),
                    (true, false) => format!("ctx->vfp[{}] ^ 0x80000000u", m + 1),
                    (true, true) => String::new(),
                };
                if high.is_empty() {
                    format!("double v = {}; {}", get(true, rm), set(true, rd, "sqrt(v)"))
                } else {
                    format!("uint32_t low = ctx->vfp[{m}], high = {high}; ctx->vfp[{d}] = low; ctx->vfp[{}] = high;", d + 1)
                }
            } else {
                match (second, top) {
                    (false, false) => format!("ctx->vfp[{rd}] = ctx->vfp[{rm}];"),
                    (false, true) => format!("ctx->vfp[{rd}] = ctx->vfp[{rm}] & 0x7FFFFFFFu;"),
                    (true, false) => format!("ctx->vfp[{rd}] = ctx->vfp[{rm}] ^ 0x80000000u;"),
                    (true, true) => set(false, rd, &format!("sqrtf({})", get(false, rm))),
                }
            };
            scalar(out, double, 9 + ((second as u32) << 1 | top as u32), (rd, rd, rm), &body)
        }
        // vcmp against a reg or zero, singles compared as doubles
        (0b0100, _) => {
            emit!(out, "    vfp_compare(ctx, {}, {});", get(double, rd), get(double, rm));
            true
        }
        (0b0101, _) => {
            emit!(out, "    vfp_compare(ctx, {}, 0.0);", get(double, rd));
            true
        }
        // vcvt between single and double
        (0b0111, true) => {
            let (vd, vm) = ((op >> 12) & 0xF, op & 0xF);
            let (d_bit, m_bit) = (op & (1 << 22) != 0, op & (1 << 5) != 0);
            if double {
                emit!(out, "    {}", set(false, sreg(vd, d_bit), &format!("(float){}", get(true, rm))));
            } else {
                emit!(out, "    {}", set(true, dreg(vd, d_bit), &format!("(double){}", get(false, sreg(vm, m_bit)))));
            }
            true
        }
        // vcvt from an int, bit 7 set means signed
        (0b1000, _) => {
            let source = sreg(op & 0xF, op & (1 << 5) != 0);
            let integer = if top { format!("(double)(int32_t)ctx->vfp[{source}]") } else { format!("(double)ctx->vfp[{source}]") };
            let value = if double { integer } else { format!("(float){integer}") };
            emit!(out, "    {}", set(double, rd, &value));
            true
        }
        // vcvt to an int rounding toward zero, the other rounding modes are rare enough for the interpreter
        (0b1100 | 0b1101, true) => {
            let source = if double { get(true, rm) } else { format!("(double){}", get(false, rm)) };
            let convert = if (op >> 16) & 1 != 0 { "vfp_to_s32" } else { "vfp_to_u32" };
            let destination = sreg((op >> 12) & 0xF, op & (1 << 22) != 0);
            emit!(out, "    ctx->vfp[{destination}] = {convert}({source});");
            true
        }
        _ => interpret(out, scope, a, op),
    }
}

/// mrc and mcr space of coprocs 10 and 11, moves between core and VFP regs and to and from fpscr
pub fn register_transfer(out: &mut String, scope: &Scope, a: u32, op: u32) -> bool {
    let coprocessor = (op >> 8) & 0xF;
    let load = op & (1 << 20) != 0;
    let rt = (op >> 12) & 0xF;
    match (coprocessor, (op >> 21) & 7) {
        // vmrs and vmsr on fpscr
        (10 | 11, 7) if (op >> 16) & 0xF == 1 => {
            if !load {
                emit!(out, "    VMSR({});", if rt == 15 { scope.at(a + 8) } else { format!("ctx->r[{rt}]") });
            } else if rt == 15 {
                emit!(out, "    {{ uint32_t f = *ctx->fpscr; ctx->n = f >> 31; ctx->z = (f >> 30) & 1; ctx->c = (f >> 29) & 1; ctx->v = (f >> 28) & 1; }}");
            } else {
                emit!(out, "    ctx->r[{rt}] = *ctx->fpscr;");
            }
            true
        }
        // vmov between a core reg and a single
        (10 | 11, 0) if rt != 15 => {
            let sn = sreg((op >> 16) & 0xF, op & (1 << 7) != 0);
            if load {
                emit!(out, "    ctx->r[{rt}] = ctx->vfp[{sn}];");
            } else {
                emit!(out, "    ctx->vfp[{sn}] = ctx->r[{rt}];");
            }
            true
        }
        _ => interpret(out, scope, a, op),
    }
}

/// ldc and stc space of coprocs 10 and 11, vldr, vstr, vldm and vstm, plus moves between two core regs and a double
pub fn load_store(out: &mut String, scope: &Scope, a: u32, op: u32) -> bool {
    let coprocessor = (op >> 8) & 0xF;
    if coprocessor != 10 && coprocessor != 11 {
        return interpret(out, scope, a, op);
    }
    let double = coprocessor == 11;
    if (op >> 21) & 0x7F == 0b110_0010 {
        return move_pair(out, scope, a, op, double);
    }
    let load = op & (1 << 20) != 0;
    let pre = op & (1 << 24) != 0;
    let up = op & (1 << 23) != 0;
    let writeback = op & (1 << 21) != 0;
    let rn = (op >> 16) & 0xF;
    if writeback && rn == 15 {
        return interpret(out, scope, a, op);
    }
    let offset = (op & 0xFF) * 4;
    let (vd, d_bit) = ((op >> 12) & 0xF, op & (1 << 22) != 0);
    let first = if double { dreg(vd, d_bit) } else { sreg(vd, d_bit) };
    let count = if pre && !writeback {
        1
    } else if double {
        (op & 0xFF) / 2
    } else {
        op & 0xFF
    };
    // a double is two words, the singles at 2N and 2N + 1
    let registers: Vec<String> = (0..count.max(1))
        .flat_map(|i| if double { vec![(first + i) * 2, (first + i) * 2 + 1] } else { vec![first + i] })
        .map(|word| format!("ctx->vfp[{}]", word & 31))
        .collect();
    let at = if up { offset as i32 } else { -(offset as i32) };
    if load && pre && !writeback && rn == 15 {
        let literal = |i: usize| scope.literal((a + 8).wrapping_add_signed(at + 4 * i as i32), 4);
        if let Some(values) = (0..registers.len()).map(literal).collect::<Option<Vec<_>>>() {
            for (register, value) in registers.iter().zip(values) {
                emit!(out, "    {register} = {value};");
            }
            return true;
        }
    }
    let base = if rn == 15 { scope.at(a + 8) } else { format!("ctx->r[{rn}]") };
    let start = match (up, pre && !writeback) {
        (true, true) => format!("base + 0x{offset:X}u"),
        (true, false) => "base".to_owned(),
        (false, _) => format!("base - 0x{offset:X}u"),
    };
    emit!(out, "    {{ uint32_t base = {base}, p = {start};");
    // vldr and vstr at base plus const, spans off the base can cover them, a word at a time
    let covered: Vec<Option<Covered>> = if pre && !writeback && rn != 15 {
        (0..registers.len()).map(|i| scope.access(a, rn, at + 4 * i as i32, 4, !load)).collect()
    } else {
        Vec::new()
    };
    if !covered.is_empty() {
        for (i, (register, covered)) in registers.iter().zip(covered).enumerate() {
            let address = address("base", at + 4 * i as i32);
            if load {
                emit!(out, "    {register} = {};", read(covered, 4, &address));
            } else {
                emit!(out, "    {};", write(covered, 4, &address, register));
            }
        }
    } else {
        words(out, load, &registers);
    }
    if writeback {
        let sign = if up { '+' } else { '-' };
        emit!(out, "    ctx->r[{rn}] = base {sign} 0x{offset:X}u;");
    }
    emit!(out, "    (void)p; }}");
    true
}

/// vmov between two core regs and a double or two singles
fn move_pair(out: &mut String, scope: &Scope, a: u32, op: u32, double: bool) -> bool {
    let load = op & (1 << 20) != 0;
    let rt = (op >> 12) & 0xF;
    let rt2 = (op >> 16) & 0xF;
    if rt == 15 || rt2 == 15 {
        return interpret(out, scope, a, op);
    }
    let (vm, m_bit) = (op & 0xF, op & (1 << 5) != 0);
    let (low, high) = if double {
        let dm = dreg(vm, m_bit);
        ((dm * 2) & 31, (dm * 2 + 1) & 31)
    } else {
        let sm = sreg(vm, m_bit);
        (sm, (sm + 1) & 31)
    };
    if load {
        emit!(out, "    ctx->r[{rt}] = ctx->vfp[{low}]; ctx->r[{rt2}] = ctx->vfp[{high}];");
    } else {
        emit!(out, "    ctx->vfp[{low}] = ctx->r[{rt}]; ctx->vfp[{high}] = ctx->r[{rt2}];");
    }
    true
}
