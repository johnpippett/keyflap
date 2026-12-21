#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
use verus_builtin_macros::verus;

verus! {

pub const MAX_B32_DECODE_INPUT: usize = 16384;
pub const MAX_B32_ENCODE_INPUT: usize = 8192;
pub const MIN_HMAC_LEN: usize = 20;
pub const MIN_TOTP_DIGITS: u32 = 6;
pub const MAX_TOTP_DIGITS: u32 = 8;
pub const MIN_TOTP_PERIOD: u32 = 15;
pub const MAX_TOTP_PERIOD: u32 = 120;
pub const MIN_TOTP_KEY_LEN: usize = 10;
pub const MAX_TOTP_KEY_LEN: usize = 128;

pub open spec fn spec_is_ws_or_hyphen(b: u8) -> bool {
    b == 0x20u8
        || b == 0x09u8
        || b == 0x0au8
        || b == 0x0bu8
        || b == 0x0cu8
        || b == 0x0du8
        || b == b'-'
}

pub open spec fn spec_b32_value(b: u8) -> Option<u8> {
    if b'A' <= b && b <= b'Z' {
        Some((b - b'A') as u8)
    } else if b'a' <= b && b <= b'z' {
        Some((b - b'a') as u8)
    } else if b'2' <= b && b <= b'7' {
        Some((b - b'2' + 26u8) as u8)
    } else {
        None
    }
}

pub open spec fn spec_b32_char(idx: u8) -> u8 {
    if idx < 26u8 {
        (b'A' + idx) as u8
    } else {
        (b'2' + (idx - 26u8)) as u8
    }
}

pub open spec fn spec_strip_ws(s: Seq<u8>) -> Seq<u8>
    decreases s.len(),
{
    if s.len() == 0 {
        Seq::empty()
    } else {
        let prefix = spec_strip_ws(s.drop_last());
        let last = s.last();
        if spec_is_ws_or_hyphen(last) {
            prefix
        } else {
            prefix.push(last)
        }
    }
}

pub open spec fn spec_strip_trailing_eq(s: Seq<u8>) -> Seq<u8>
    decreases s.len(),
{
    if s.len() == 0 {
        Seq::empty()
    } else if s.last() == b'=' {
        spec_strip_trailing_eq(s.drop_last())
    } else {
        s
    }
}

pub open spec fn spec_clean_bytes(s: Seq<u8>) -> Seq<u8> {
    spec_strip_trailing_eq(spec_strip_ws(s))
}

pub open spec fn spec_map_b32(s: Seq<u8>) -> Option<Seq<u8>>
    decreases s.len(),
{
    if s.len() == 0 {
        Some(Seq::empty())
    } else {
        match (spec_map_b32(s.drop_last()), spec_b32_value(s.last())) {
            (Some(prev), Some(v)) => Some(prev.push(v)),
            _ => None,
        }
    }
}

pub open spec fn spec_clean_symbols(s: Seq<u8>) -> Option<Seq<u8>> {
    spec_map_b32(spec_clean_bytes(s))
}

pub open spec fn spec_pow2(n: nat) -> nat
    decreases n,
{
    if n == 0 {
        1
    } else {
        2 * spec_pow2((n - 1) as nat)
    }
}

pub open spec fn spec_pow10(d: nat) -> nat
    decreases d,
{
    if d == 0 {
        1
    } else {
        10 * spec_pow10((d - 1) as nat)
    }
}

pub open spec fn spec_nat_to_bits(v: nat, width: nat) -> Seq<bool>
    decreases width,
{
    if width == 0 {
        Seq::empty()
    } else {
        let rem = (width - 1) as nat;
        spec_nat_to_bits(v / 2, rem).push((v % 2) == 1)
    }
}

pub open spec fn spec_bits_to_nat(bits: Seq<bool>) -> nat
    decreases bits.len(),
{
    if bits.len() == 0 {
        0
    } else {
        2 * spec_bits_to_nat(bits.drop_last()) + if bits.last() { 1nat } else { 0nat }
    }
}

pub open spec fn spec_symbols_to_bits(syms: Seq<u8>) -> Seq<bool>
    decreases syms.len(),
{
    if syms.len() == 0 {
        Seq::empty()
    } else {
        spec_symbols_to_bits(syms.drop_last()) + spec_nat_to_bits(syms.last() as nat, 5)
    }
}

pub open spec fn spec_bytes_to_bits(bytes: Seq<u8>) -> Seq<bool>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Seq::empty()
    } else {
        spec_bytes_to_bits(bytes.drop_last()) + spec_nat_to_bits(bytes.last() as nat, 8)
    }
}

pub open spec fn spec_bits_to_bytes(bits: Seq<bool>) -> Seq<u8> {
    Seq::new(
        (bits.len() / 8) as nat,
        |i: int| spec_bits_to_nat(bits.subrange(i * 8, i * 8 + 8)) as u8,
    )
}

pub open spec fn spec_bits_to_symbols(bits: Seq<bool>) -> Seq<u8> {
    let total = (bits.len() + 4) / 5;
    Seq::new(
        total as nat,
        |i: int| {
            let start = i * 5;
            let end = start + 5;
            let chunk = if end <= bits.len() {
                bits.subrange(start, end)
            } else {
                bits.subrange(start, bits.len() as int) + Seq::new((end - bits.len()) as nat, |_j: int| false)
            };
            spec_bits_to_nat(chunk) as u8
        },
    )
}

pub open spec fn spec_rfc4226_offset(mac: Seq<u8>) -> int {
    (mac.last() & 0x0fu8) as int
}

pub open spec fn spec_rfc4226_bin_code(mac: Seq<u8>) -> int {
    let off = spec_rfc4226_offset(mac);
    ((mac[off] & 0x7fu8) as int) * 16_777_216
        + (mac[off + 1] as int) * 65_536
        + (mac[off + 2] as int) * 256
        + (mac[off + 3] as int)
}

pub open spec fn spec_rfc4226_code(mac: Seq<u8>, digits: nat) -> int {
    spec_rfc4226_bin_code(mac) % (spec_pow10(digits) as int)
}

pub open spec fn spec_parse_decimal(s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        10 * spec_parse_decimal(s.drop_last()) + (s.last() - b'0') as nat
    }
}

proof fn lemma_pow2_small()
    ensures
        spec_pow2(0) == 1,
        spec_pow2(1) == 2,
        spec_pow2(2) == 4,
        spec_pow2(3) == 8,
        spec_pow2(4) == 16,
        spec_pow2(5) == 32,
        spec_pow2(6) == 64,
        spec_pow2(7) == 128,
        spec_pow2(8) == 256,
{
    assert(spec_pow2(0) == 1) by (compute);
    assert(spec_pow2(1) == 2) by (compute);
    assert(spec_pow2(2) == 4) by (compute);
    assert(spec_pow2(3) == 8) by (compute);
    assert(spec_pow2(4) == 16) by (compute);
    assert(spec_pow2(5) == 32) by (compute);
    assert(spec_pow2(6) == 64) by (compute);
    assert(spec_pow2(7) == 128) by (compute);
    assert(spec_pow2(8) == 256) by (compute);
}

proof fn lemma_pow2_pos(n: nat)
    ensures
        spec_pow2(n) >= 1,
    decreases n,
{
    if n > 0 {
        lemma_pow2_pos((n - 1) as nat);
    }
}

proof fn lemma_pow2_add(a: nat, b: nat)
    ensures
        spec_pow2(a + b) == spec_pow2(a) * spec_pow2(b),
    decreases b,
{
    if b == 0 {
        assert(spec_pow2(0) == 1);
    } else {
        lemma_pow2_add(a, (b - 1) as nat);
        assert(a + b == (a + (b - 1)) + 1);
        assert(spec_pow2(a + b) == 2 * spec_pow2((a + (b - 1)) as nat));
        assert(spec_pow2(b) == 2 * spec_pow2((b - 1) as nat));
        assert(spec_pow2(a) * (2 * spec_pow2((b - 1) as nat)) == 2 * (spec_pow2(a) * spec_pow2((b - 1) as nat))) by (nonlinear_arith);
    }
}

proof fn lemma_nat_to_bits_len(v: nat, width: nat)
    ensures
        spec_nat_to_bits(v, width).len() == width,
    decreases width,
{
    if width > 0 {
        lemma_nat_to_bits_len(v / 2, (width - 1) as nat);
    }
}

proof fn lemma_bits_to_nat_bound(bits: Seq<bool>)
    ensures
        spec_bits_to_nat(bits) < spec_pow2(bits.len()),
    decreases bits.len(),
{
    if bits.len() == 0 {
    } else {
        lemma_bits_to_nat_bound(bits.drop_last());
    }
}

proof fn lemma_bits_to_nat_nat_to_bits(v: nat, width: nat)
    requires
        v < spec_pow2(width),
    ensures
        spec_bits_to_nat(spec_nat_to_bits(v, width)) == v,
    decreases width,
{
    if width == 0 {
    } else {
        lemma_bits_to_nat_nat_to_bits(v / 2, (width - 1) as nat);
        let b = spec_nat_to_bits(v, width);
        assert(b.drop_last() =~= spec_nat_to_bits(v / 2, (width - 1) as nat));
    }
}

proof fn lemma_bits_to_nat_concat(a: Seq<bool>, b: Seq<bool>)
    ensures
        spec_bits_to_nat(a + b) == spec_bits_to_nat(a) * spec_pow2(b.len()) + spec_bits_to_nat(b),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
        assert(spec_pow2(0) == 1);
        assert(spec_bits_to_nat(b) == 0);
    } else {
        let b0 = b.drop_last();
        lemma_bits_to_nat_concat(a, b0);
        assert((a + b).drop_last() =~= a + b0);
        assert((a + b).last() == b.last());
        let p = spec_pow2(b0.len());
        assert(spec_pow2(b.len()) == 2 * p);
        assert(2 * (spec_bits_to_nat(a) * p + spec_bits_to_nat(b0)) == spec_bits_to_nat(a) * (2 * p) + 2 * spec_bits_to_nat(b0)) by (nonlinear_arith);
    }
}

proof fn lemma_bits_to_nat_zeros(n: nat)
    ensures
        spec_bits_to_nat(Seq::new(n, |_i: int| false)) == 0,
    decreases n,
{
    if n > 0 {
        let s = Seq::new(n, |_i: int| false);
        assert(s.drop_last() =~= Seq::new((n - 1) as nat, |_i: int| false));
        lemma_bits_to_nat_zeros((n - 1) as nat);
    }
}

proof fn lemma_bits_split_div_mod(bits: Seq<bool>, k: nat)
    requires
        k <= bits.len(),
    ensures
        spec_bits_to_nat(bits.subrange(0, (bits.len() - k) as int)) == spec_bits_to_nat(bits) / spec_pow2(k),
        spec_bits_to_nat(bits.subrange((bits.len() - k) as int, bits.len() as int)) == spec_bits_to_nat(bits) % spec_pow2(k),
{
    let hi = bits.subrange(0, (bits.len() - k) as int);
    let lo = bits.subrange((bits.len() - k) as int, bits.len() as int);
    assert(hi + lo =~= bits);
    lemma_bits_to_nat_concat(hi, lo);
    lemma_bits_to_nat_bound(lo);
    lemma_pow2_pos(k);
    let p = spec_pow2(k);
    let q = spec_bits_to_nat(hi);
    let r = spec_bits_to_nat(lo);
    assert(r < p);
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(
        (q * p + r) as int,
        p as int,
        q as int,
        r as int,
    );
}

proof fn lemma_symbols_to_bits_len(syms: Seq<u8>)
    ensures
        spec_symbols_to_bits(syms).len() == syms.len() * 5,
    decreases syms.len(),
{
    if syms.len() > 0 {
        lemma_symbols_to_bits_len(syms.drop_last());
        lemma_nat_to_bits_len(syms.last() as nat, 5);
    }
}

proof fn lemma_bytes_to_bits_len(bytes: Seq<u8>)
    ensures
        spec_bytes_to_bits(bytes).len() == bytes.len() * 8,
    decreases bytes.len(),
{
    if bytes.len() > 0 {
        lemma_bytes_to_bits_len(bytes.drop_last());
        lemma_nat_to_bits_len(bytes.last() as nat, 8);
    }
}

proof fn lemma_strip_ws_concat(a: Seq<u8>, b: Seq<u8>)
    ensures
        spec_strip_ws(a + b) =~= spec_strip_ws(a) + spec_strip_ws(b),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
    } else {
        lemma_strip_ws_concat(a, b.drop_last());
        assert((a + b).drop_last() =~= a + b.drop_last());
        assert((a + b).last() == b.last());
    }
}

proof fn lemma_strip_ws_all_eq_or_ws(s: Seq<u8>)
    requires
        forall|i: int| 0 <= i < s.len() ==> spec_is_ws_or_hyphen(#[trigger] s[i]) || s[i] == b'=',
    ensures
        forall|j: int| 0 <= j < spec_strip_ws(s).len() ==> spec_strip_ws(s)[j] == b'=',
    decreases s.len(),
{
    if s.len() > 0 {
        let pre = s.drop_last();
        assert forall|i: int| 0 <= i < pre.len() implies spec_is_ws_or_hyphen(#[trigger] pre[i]) || pre[i] == b'=' by {
            assert(pre[i] == s[i]);
        };
        lemma_strip_ws_all_eq_or_ws(pre);
        let last = s.last();
        assert(last == s[s.len() - 1]);
        let res = spec_strip_ws(s);
        let pre_res = spec_strip_ws(pre);
        assert forall|j: int| 0 <= j < res.len() implies res[j] == b'=' by {
            if spec_is_ws_or_hyphen(last) {
                assert(res[j] == pre_res[j]);
            } else if j < pre_res.len() {
                assert(res[j] == pre_res[j]);
            } else {
                assert(res[j] == last);
                assert(last == b'=');
            }
        };
    }
}

proof fn lemma_strip_trailing_eq_drop_eq_suffix(a: Seq<u8>, b: Seq<u8>)
    requires
        forall|i: int| 0 <= i < b.len() ==> b[i] == b'=',
    ensures
        spec_strip_trailing_eq(a + b) =~= spec_strip_trailing_eq(a),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
    } else {
        assert((a + b).drop_last() =~= a + b.drop_last());
        assert((a + b).last() == b'=');
        lemma_strip_trailing_eq_drop_eq_suffix(a, b.drop_last());
    }
}

proof fn lemma_strip_ws_last_non_ws(s: Seq<u8>)
    requires
        s.len() > 0,
        !spec_is_ws_or_hyphen(s.last()),
    ensures
        spec_strip_ws(s).len() > 0,
        spec_strip_ws(s).last() == s.last(),
{
}

proof fn lemma_effective_end_equiv(input: Seq<u8>, eff_end: int)
    requires
        0 <= eff_end <= input.len(),
        forall|i: int| eff_end <= i < input.len() ==> spec_is_ws_or_hyphen(#[trigger] input[i]) || input[i] == b'=',
        eff_end > 0 ==> (!spec_is_ws_or_hyphen(input[eff_end - 1]) && input[eff_end - 1] != b'='),
    ensures
        spec_clean_bytes(input) =~= spec_strip_ws(input.subrange(0, eff_end)),
{
    let pre = input.subrange(0, eff_end);
    let suf = input.subrange(eff_end, input.len() as int);
    assert(pre + suf =~= input);
    lemma_strip_ws_concat(pre, suf);
    lemma_strip_ws_all_eq_or_ws(suf);
    lemma_strip_trailing_eq_drop_eq_suffix(spec_strip_ws(pre), spec_strip_ws(suf));
    if eff_end == 0 {
        assert(pre =~= Seq::empty());
    } else {
        lemma_strip_ws_last_non_ws(pre);
    }
}

proof fn lemma_strip_ws_len_le(s: Seq<u8>)
    ensures
        spec_strip_ws(s).len() <= s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_strip_ws_len_le(s.drop_last());
    }
}

proof fn lemma_map_b32_none_from_invalid(s: Seq<u8>, k: int)
    requires
        0 <= k < s.len(),
        spec_b32_value(s[k]).is_none(),
    ensures
        spec_map_b32(s).is_none(),
    decreases s.len(),
{
    if k == s.len() - 1 {
    } else {
        lemma_map_b32_none_from_invalid(s.drop_last(), k);
    }
}

proof fn lemma_map_b32_prefix_none(a: Seq<u8>, b: Seq<u8>)
    requires
        spec_map_b32(a).is_none(),
    ensures
        spec_map_b32(a + b).is_none(),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
    } else {
        assert((a + b).drop_last() =~= a + b.drop_last());
        lemma_map_b32_prefix_none(a, b.drop_last());
    }
}

proof fn lemma_b32_char_roundtrip(idx: u8)
    requires
        idx < 32u8,
    ensures
        !spec_is_ws_or_hyphen(spec_b32_char(idx)),
        spec_b32_char(idx) != b'=',
        spec_b32_value(spec_b32_char(idx)) == Some(idx),
{
}

proof fn lemma_clean_symbols_of_encoded(syms: Seq<u8>)
    requires
        forall|i: int| 0 <= i < syms.len() ==> syms[i] < 32u8,
    ensures
        spec_clean_symbols(Seq::new(syms.len(), |i: int| spec_b32_char(syms[i]))) == Some(syms),
{
    let enc = Seq::new(syms.len(), |i: int| spec_b32_char(syms[i]));
    lemma_strip_ws_identity(enc);
    if enc.len() > 0 {
        lemma_b32_char_roundtrip(syms.last());
    }
    lemma_map_b32_encoded(syms);
}

proof fn lemma_strip_ws_identity(s: Seq<u8>)
    requires
        forall|i: int| 0 <= i < s.len() ==> !spec_is_ws_or_hyphen(#[trigger] s[i]),
    ensures
        spec_strip_ws(s) =~= s,
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_strip_ws_identity(s.drop_last());
    }
}

proof fn lemma_map_b32_encoded(syms: Seq<u8>)
    requires
        forall|i: int| 0 <= i < syms.len() ==> syms[i] < 32u8,
    ensures
        spec_map_b32(Seq::new(syms.len(), |i: int| spec_b32_char(syms[i]))) == Some(syms),
    decreases syms.len(),
{
    if syms.len() == 0 {
        assert(Seq::new(0, |i: int| spec_b32_char(syms[i])) =~= Seq::empty());
    } else {
        let enc = Seq::new(syms.len(), |i: int| spec_b32_char(syms[i]));
        let pre = syms.drop_last();
        assert(enc.drop_last() =~= Seq::new(pre.len(), |i: int| spec_b32_char(pre[i])));
        lemma_map_b32_encoded(pre);
        lemma_b32_char_roundtrip(syms.last());
        assert(pre.push(syms.last()) =~= syms);
    }
}

pub proof fn lemma_encode_decode_roundtrip(bytes: Seq<u8>)
    ensures
        spec_bits_to_bytes(spec_symbols_to_bits(spec_bits_to_symbols(spec_bytes_to_bits(bytes)))) =~= bytes,
{
    let bits = spec_bytes_to_bits(bytes);
    lemma_bytes_to_bits_len(bytes);
    let syms = spec_bits_to_symbols(bits);
    let round_bits = spec_symbols_to_bits(syms);
    lemma_symbols_to_bits_len(syms);
    let pad = (syms.len() * 5 - bits.len()) as nat;
    assert(pad < 5);
    assert(round_bits.len() == bits.len() + pad);
    lemma_symbols_to_bits_prefix_eq(bits);
    assert(round_bits.subrange(0, bits.len() as int) =~= bits);
    let out = spec_bits_to_bytes(round_bits);
    assert(round_bits.len() / 8 == bytes.len());
    assert forall|i: int| 0 <= i < bytes.len() implies out[i] == bytes[i] by {
        assert(round_bits.subrange(i * 8, i * 8 + 8) =~= bits.subrange(i * 8, i * 8 + 8));
        lemma_bytes_to_bits_chunk(bytes, i);
        lemma_pow2_small();
        lemma_bits_to_nat_nat_to_bits(bytes[i] as nat, 8);
    };
}

proof fn lemma_bytes_to_bits_chunk(bytes: Seq<u8>, idx: int)
    requires
        0 <= idx < bytes.len(),
    ensures
        spec_bytes_to_bits(bytes).subrange(idx * 8, idx * 8 + 8) =~= spec_nat_to_bits(bytes[idx] as nat, 8),
    decreases bytes.len(),
{
    let pre = bytes.drop_last();
    lemma_bytes_to_bits_len(pre);
    lemma_nat_to_bits_len(bytes.last() as nat, 8);
    if idx == bytes.len() - 1 {
    } else {
        lemma_bytes_to_bits_chunk(pre, idx);
    }
}

proof fn lemma_symbols_to_bits_chunk(syms: Seq<u8>, idx: int)
    requires
        0 <= idx < syms.len(),
    ensures
        spec_symbols_to_bits(syms).subrange(idx * 5, idx * 5 + 5) =~= spec_nat_to_bits(syms[idx] as nat, 5),
    decreases syms.len(),
{
    let pre = syms.drop_last();
    lemma_symbols_to_bits_len(pre);
    lemma_nat_to_bits_len(syms.last() as nat, 5);
    if idx == syms.len() - 1 {
    } else {
        lemma_symbols_to_bits_chunk(pre, idx);
    }
}

proof fn lemma_nat_to_bits_bits_to_nat(bits: Seq<bool>)
    ensures
        spec_nat_to_bits(spec_bits_to_nat(bits), bits.len()) =~= bits,
    decreases bits.len(),
{
    if bits.len() > 0 {
        let pre = bits.drop_last();
        let v = spec_bits_to_nat(bits);
        let pv = spec_bits_to_nat(pre);
        assert(v / 2 == pv);
        assert((v % 2 == 1) == bits.last());
        lemma_nat_to_bits_bits_to_nat(pre);
    }
}

proof fn lemma_symbols_to_bits_prefix_eq(bits: Seq<bool>)
    ensures
        spec_symbols_to_bits(spec_bits_to_symbols(bits)).subrange(0, bits.len() as int) =~= bits,
{
    let syms = spec_bits_to_symbols(bits);
    let round = spec_symbols_to_bits(syms);
    lemma_symbols_to_bits_len(syms);
    assert(round.len() >= bits.len());
    assert forall|k: int| 0 <= k < bits.len() implies round[k] == bits[k] by {
        let idx = k / 5;
        let rem = k % 5;
        assert(0 <= idx < syms.len());
        lemma_symbols_to_bits_chunk(syms, idx);
        let start = idx * 5;
        let end = start + 5;
        let chunk = if end <= bits.len() {
            bits.subrange(start, end)
        } else {
            bits.subrange(start, bits.len() as int) + Seq::new((end - bits.len()) as nat, |_j: int| false)
        };
        assert(chunk.len() == 5);
        lemma_bits_to_nat_bound(chunk);
        lemma_pow2_small();
        assert(syms[idx] as nat == spec_bits_to_nat(chunk));
        lemma_nat_to_bits_bits_to_nat(chunk);
        assert(round.subrange(start, end) =~= chunk);
        assert(round[k] == chunk[rem]);
    };
}

pub fn is_ws_or_hyphen(b: u8) -> (res: bool)
    ensures
        res == spec_is_ws_or_hyphen(b),
{
    b == 0x20u8
        || b == 0x09u8
        || b == 0x0au8
        || b == 0x0bu8
        || b == 0x0cu8
        || b == 0x0du8
        || b == b'-'
}

pub fn b32_value(b: u8) -> (res: Option<u8>)
    ensures
        res == spec_b32_value(b),
        res matches Some(v) ==> v < 32u8,
{
    if b'A' <= b && b <= b'Z' {
        Some(b - b'A')
    } else if b'a' <= b && b <= b'z' {
        Some(b - b'a')
    } else if b'2' <= b && b <= b'7' {
        Some(b - b'2' + 26u8)
    } else {
        None
    }
}

pub fn b32_char(idx: u8) -> (res: u8)
    requires
        idx < 32u8,
    ensures
        res == spec_b32_char(idx),
        spec_b32_value(res) == Some(idx),
        !spec_is_ws_or_hyphen(res),
        res != b'=',
{
    if idx < 26u8 {
        b'A' + idx
    } else {
        b'2' + (idx - 26u8)
    }
}

pub fn base32_decode(input: &[u8], out: &mut [u8]) -> (res: Option<usize>)
    requires
        input.len() <= MAX_B32_DECODE_INPUT,
        old(out).len() >= input.len(),
    ensures
        res.is_none() <==> spec_clean_symbols(input@).is_none(),
        res matches Some(n) ==> {
            &&& spec_clean_symbols(input@).is_some()
            &&& n <= old(out).len()
            &&& n as int == (spec_clean_symbols(input@).unwrap().len() * 5) / 8
            &&& final(out)@.subrange(0, n as int) =~= spec_bits_to_bytes(spec_symbols_to_bits(spec_clean_symbols(input@).unwrap()))
        },
{
    let mut eff_end: usize = input.len();
    while eff_end > 0
        invariant
            eff_end <= input.len(),
            forall|k: int| eff_end <= k < input.len() ==> spec_is_ws_or_hyphen(#[trigger] input@[k]) || input@[k] == b'=',
        ensures
            eff_end > 0 ==> (!spec_is_ws_or_hyphen(input@[eff_end - 1]) && input@[eff_end - 1] != b'='),
        decreases eff_end,
    {
        let b = input[eff_end - 1];
        if is_ws_or_hyphen(b) || b == b'=' {
            eff_end = eff_end - 1;
        } else {
            break;
        }
    }

    proof {
        lemma_effective_end_equiv(input@, eff_end as int);
    }

    let mut i: usize = 0;
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut out_len: usize = 0;
    let ghost mut syms: Seq<u8> = Seq::empty();

    while i < eff_end
        invariant
            0 <= i <= eff_end <= input.len() <= MAX_B32_DECODE_INPUT,
            out.len() == old(out).len(),
            out.len() >= input.len(),
            bits <= 7u32,
            (value as nat) < spec_pow2(bits as nat),
            spec_clean_bytes(input@) =~= spec_strip_ws(input@.subrange(0, eff_end as int)),
            spec_map_b32(spec_strip_ws(input@.subrange(0, i as int))) == Some(syms),
            forall|k: int| 0 <= k < syms.len() ==> syms[k] < 32u8,
            syms.len() <= i as int,
            out_len as int == (syms.len() * 5) / 8,
            bits as int == (syms.len() * 5) % 8,
            out_len <= out.len(),
            out@.subrange(0, out_len as int) =~= spec_bits_to_bytes(spec_symbols_to_bits(syms)),
            spec_symbols_to_bits(syms).len() == syms.len() * 5,
            value as nat == spec_bits_to_nat(
                spec_symbols_to_bits(syms).subrange(out_len as int * 8, (syms.len() * 5) as int),
            ),
        decreases eff_end - i,
    {
        let b = input[i];
        let ghost pre_in = input@.subrange(0, i as int);
        let ghost next_in = input@.subrange(0, (i + 1) as int);
        proof {
            assert(next_in.drop_last() =~= pre_in);
            assert(next_in.last() == b);
        }

        if is_ws_or_hyphen(b) {
            proof {
                assert(spec_strip_ws(next_in) =~= spec_strip_ws(pre_in));
            }
            i = i + 1;
        } else {
            let idx_opt = b32_value(b);
            if idx_opt.is_none() {
                proof {
                    let clean_eff = spec_strip_ws(input@.subrange(0, eff_end as int));
                    let suf = input@.subrange((i + 1) as int, eff_end as int);
                    assert(next_in + suf =~= input@.subrange(0, eff_end as int));
                    lemma_strip_ws_concat(next_in, suf);
                    let s_next = spec_strip_ws(next_in);
                    assert(s_next.drop_last() =~= spec_strip_ws(pre_in));
                    assert(s_next.last() == b);
                    assert(spec_map_b32(s_next).is_none());
                    lemma_map_b32_prefix_none(s_next, spec_strip_ws(suf));
                    assert(spec_clean_symbols(input@).is_none());
                }
                return None;
            }
            let idx = idx_opt.unwrap();
            let ghost old_syms = syms;
            let ghost old_bits_seq = spec_symbols_to_bits(old_syms);
            let ghost old_value = value;
            let ghost old_bits = bits;

            proof {
                lemma_symbols_to_bits_len(old_syms);
                lemma_pow2_small();
                assert(spec_pow2(bits as nat) <= 128);
            }

            let new_val: u32 = value * 32u32 + (idx as u32);
            let new_bits: u32 = bits + 5u32;

            proof {
                syms = old_syms.push(idx);
                let s_next = spec_strip_ws(next_in);
                assert(s_next.drop_last() =~= spec_strip_ws(pre_in));
                assert(s_next.last() == b);
                assert(spec_map_b32(s_next) == Some(syms));
                let new_bits_seq = spec_symbols_to_bits(syms);
                lemma_symbols_to_bits_len(syms);
                assert(syms.drop_last() =~= old_syms);
                let idx_bits = spec_nat_to_bits(idx as nat, 5);
                lemma_nat_to_bits_len(idx as nat, 5);
                lemma_bits_to_nat_nat_to_bits(idx as nat, 5);
                assert(new_bits_seq =~= old_bits_seq + idx_bits);
                let tail_old = old_bits_seq.subrange(out_len as int * 8, (old_syms.len() * 5) as int);
                let tail_new = new_bits_seq.subrange(out_len as int * 8, (syms.len() * 5) as int);
                assert(tail_new =~= tail_old + idx_bits);
                lemma_bits_to_nat_concat(tail_old, idx_bits);
                assert(new_val as nat == spec_bits_to_nat(tail_new));
                lemma_bits_to_nat_bound(tail_new);
            }

            if new_bits >= 8u32 {
                let shift: u32 = new_bits - 8u32;
                let divisor: u32 = pow2_small_u32(shift);
                proof {
                    let new_bits_seq = spec_symbols_to_bits(syms);
                    let tail_new = new_bits_seq.subrange(out_len as int * 8, (syms.len() * 5) as int);
                    lemma_bits_split_div_mod(tail_new, shift as nat);
                    lemma_bits_to_nat_bound(tail_new.subrange(0, 8));
                    assert((new_val / divisor) < 256u32);
                }
                let byte_val: u8 = (new_val / divisor) as u8;
                let rem_val: u32 = new_val % divisor;

                let ghost old_out = out@;
                out[out_len] = byte_val;

                proof {
                    let new_bits_seq = spec_symbols_to_bits(syms);
                    let tail_new = new_bits_seq.subrange(out_len as int * 8, (syms.len() * 5) as int);
                    assert(tail_new.len() == new_bits as int);
                    lemma_bits_split_div_mod(tail_new, shift as nat);
                    assert(tail_new.subrange(0, 8) =~= new_bits_seq.subrange(out_len as int * 8, out_len as int * 8 + 8));
                    assert(tail_new.subrange(8, tail_new.len() as int) =~= new_bits_seq.subrange((out_len as int + 1) * 8, (syms.len() * 5) as int));
                    assert(byte_val as nat == spec_bits_to_nat(new_bits_seq.subrange(out_len as int * 8, out_len as int * 8 + 8)));
                    assert(rem_val as nat == spec_bits_to_nat(new_bits_seq.subrange((out_len as int + 1) * 8, (syms.len() * 5) as int)));
                    assert((rem_val as nat) < spec_pow2(shift as nat));
                    assert forall|k: int| 0 <= k < out_len as int implies
                        #[trigger] out@[k] == spec_bits_to_bytes(new_bits_seq)[k]
                    by {
                        assert(out@[k] == old_out[k]);
                        assert(old_out.subrange(0, out_len as int)[k] == spec_bits_to_bytes(old_bits_seq)[k]);
                        assert(new_bits_seq.subrange(k * 8, k * 8 + 8) =~= old_bits_seq.subrange(k * 8, k * 8 + 8));
                    };
                    assert(out@[out_len as int] == spec_bits_to_bytes(new_bits_seq)[out_len as int]);
                    assert(out@.subrange(0, (out_len + 1) as int) =~= spec_bits_to_bytes(new_bits_seq));
                }

                out_len = out_len + 1;
                bits = shift;
                value = rem_val;
            } else {
                proof {
                    let new_bits_seq = spec_symbols_to_bits(syms);
                    assert forall|k: int| 0 <= k < out_len as int implies
                        #[trigger] out@[k] == spec_bits_to_bytes(new_bits_seq)[k]
                    by {
                        assert(out@.subrange(0, out_len as int)[k] == spec_bits_to_bytes(old_bits_seq)[k]);
                        assert(new_bits_seq.subrange(k * 8, k * 8 + 8) =~= old_bits_seq.subrange(k * 8, k * 8 + 8));
                    };
                    assert(out@.subrange(0, out_len as int) =~= spec_bits_to_bytes(new_bits_seq));
                }
                bits = new_bits;
                value = new_val;
            }
            i = i + 1;
        }
    }

    Some(out_len)
}

fn pow2_small_u32(shift: u32) -> (res: u32)
    requires
        shift <= 7u32,
    ensures
        res as nat == spec_pow2(shift as nat),
        res > 0u32,
{
    proof {
        lemma_pow2_small();
    }
    if shift == 0u32 {
        1u32
    } else if shift == 1u32 {
        2u32
    } else if shift == 2u32 {
        4u32
    } else if shift == 3u32 {
        8u32
    } else if shift == 4u32 {
        16u32
    } else if shift == 5u32 {
        32u32
    } else if shift == 6u32 {
        64u32
    } else {
        128u32
    }
}

pub fn base32_encode(bytes: &[u8], out: &mut [u8]) -> (res: usize)
    requires
        bytes.len() <= MAX_B32_ENCODE_INPUT,
        old(out).len() >= (bytes.len() * 8 + 4) / 5,
    ensures
        res as int == (bytes.len() * 8 + 4) / 5,
        res <= old(out).len(),
        spec_clean_symbols(final(out)@.subrange(0, res as int)) == Some(spec_bits_to_symbols(spec_bytes_to_bits(bytes@))),
        spec_bits_to_bytes(spec_symbols_to_bits(spec_clean_symbols(final(out)@.subrange(0, res as int)).unwrap())) =~= bytes@,
{
    let mut i: usize = 0;
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut out_len: usize = 0;
    let ghost mut syms: Seq<u8> = Seq::empty();

    while i < bytes.len()
        invariant
            0 <= i <= bytes.len() <= MAX_B32_ENCODE_INPUT,
            out.len() == old(out).len(),
            out.len() >= (bytes.len() * 8 + 4) / 5,
            bits <= 4u32,
            (value as nat) < spec_pow2(bits as nat),
            out_len as int == (i as int * 8) / 5,
            bits as int == (i as int * 8) % 5,
            syms.len() == out_len as int,
            forall|k: int| 0 <= k < syms.len() ==> syms[k] < 32u8,
            out@.subrange(0, out_len as int) =~= Seq::new(syms.len(), |k: int| spec_b32_char(syms[k])),
            spec_bytes_to_bits(bytes@.subrange(0, i as int)).len() == i as int * 8,
            forall|k: int| 0 <= k < out_len as int ==>
                syms[k] as nat == spec_bits_to_nat(spec_bytes_to_bits(bytes@.subrange(0, i as int)).subrange(k * 5, k * 5 + 5)),
            value as nat == spec_bits_to_nat(
                spec_bytes_to_bits(bytes@.subrange(0, i as int)).subrange(out_len as int * 5, i as int * 8),
            ),
        decreases bytes.len() - i,
    {
        let b = bytes[i];
        let ghost pre_bytes = bytes@.subrange(0, i as int);
        let ghost next_bytes = bytes@.subrange(0, (i + 1) as int);
        let ghost pre_bits = spec_bytes_to_bits(pre_bytes);
        let ghost next_bits = spec_bytes_to_bits(next_bytes);

        proof {
            assert(next_bytes.drop_last() =~= pre_bytes);
            assert(next_bytes.last() == b);
            lemma_bytes_to_bits_len(pre_bytes);
            lemma_bytes_to_bits_len(next_bytes);
            let b_bits = spec_nat_to_bits(b as nat, 8);
            lemma_nat_to_bits_len(b as nat, 8);
            lemma_pow2_small();
            lemma_bits_to_nat_nat_to_bits(b as nat, 8);
            assert(next_bits =~= pre_bits + b_bits);
            assert(spec_pow2(bits as nat) <= 16);
        }

        value = value * 256u32 + (b as u32);
        bits = bits + 8u32;

        proof {
            let tail_old = pre_bits.subrange(out_len as int * 5, i as int * 8);
            let b_bits = spec_nat_to_bits(b as nat, 8);
            let tail_new = next_bits.subrange(out_len as int * 5, (i as int + 1) * 8);
            assert(tail_new =~= tail_old + b_bits);
            lemma_bits_to_nat_concat(tail_old, b_bits);
            assert(value as nat == spec_bits_to_nat(tail_new));
            lemma_bits_to_nat_bound(tail_new);
            assert forall|k: int| 0 <= k < out_len as int implies
                syms[k] as nat == spec_bits_to_nat(next_bits.subrange(k * 5, k * 5 + 5))
            by {
                assert(next_bits.subrange(k * 5, k * 5 + 5) =~= pre_bits.subrange(k * 5, k * 5 + 5));
            };
        }

        while bits >= 5u32
            invariant
                0 <= i < bytes.len() <= MAX_B32_ENCODE_INPUT,
                out.len() == old(out).len(),
                out.len() >= (bytes.len() * 8 + 4) / 5,
                bits <= 12u32,
                next_bits.len() == (i as int + 1) * 8,
                out_len as int * 5 + bits as int == (i as int + 1) * 8,
                (value as nat) < spec_pow2(bits as nat),
                syms.len() == out_len as int,
                forall|k: int| 0 <= k < syms.len() ==> syms[k] < 32u8,
                out@.subrange(0, out_len as int) =~= Seq::new(syms.len(), |k: int| spec_b32_char(syms[k])),
                forall|k: int| 0 <= k < out_len as int ==>
                    syms[k] as nat == spec_bits_to_nat(next_bits.subrange(k * 5, k * 5 + 5)),
                value as nat == spec_bits_to_nat(
                    next_bits.subrange(out_len as int * 5, (i as int + 1) * 8),
                ),
            decreases bits,
        {
            let shift: u32 = bits - 5u32;
            let divisor: u32 = pow2_small_u32(shift);
            proof {
                let tail = next_bits.subrange(out_len as int * 5, (i as int + 1) * 8);
                assert(tail.len() == bits as int);
                lemma_bits_split_div_mod(tail, shift as nat);
                lemma_bits_to_nat_bound(tail.subrange(0, 5));
                lemma_pow2_small();
                assert((value / divisor) < 32u32);
            }
            let sym: u8 = (value / divisor) as u8;
            let rem: u32 = value % divisor;

            proof {
                let tail = next_bits.subrange(out_len as int * 5, (i as int + 1) * 8);
                lemma_bits_split_div_mod(tail, shift as nat);
                assert(tail.subrange(0, 5) =~= next_bits.subrange(out_len as int * 5, out_len as int * 5 + 5));
                assert(tail.subrange(5, tail.len() as int) =~= next_bits.subrange((out_len as int + 1) * 5, (i as int + 1) * 8));
                assert((rem as nat) < spec_pow2(shift as nat));
            }

            let ch = b32_char(sym);
            let ghost old_out = out@;
            let ghost old_syms = syms;
            out[out_len] = ch;
            proof {
                syms = old_syms.push(sym);
                assert forall|k: int| 0 <= k < (out_len + 1) as int implies
                    #[trigger] out@[k] == spec_b32_char(syms[k])
                by {
                    if k < out_len as int {
                        assert(out@[k] == old_out[k]);
                        assert(old_out.subrange(0, out_len as int)[k] == spec_b32_char(old_syms[k]));
                        assert(syms[k] == old_syms[k]);
                    } else {
                        assert(out@[k] == ch);
                        assert(syms[k] == sym);
                    }
                };
                assert(out@.subrange(0, (out_len + 1) as int) =~= Seq::new(syms.len(), |k: int| spec_b32_char(syms[k])));
            }
            out_len = out_len + 1;
            bits = shift;
            value = rem;
        }
        i = i + 1;
    }

    proof {
        assert(bytes@.subrange(0, bytes.len() as int) =~= bytes@);
        lemma_bytes_to_bits_len(bytes@);
    }

    if bits > 0u32 {
        let pad_len: u32 = 5u32 - bits;
        let factor: u32 = pow2_small_u32(pad_len);
        proof {
            let full_bits = spec_bytes_to_bits(bytes@);
            let tail = full_bits.subrange(out_len as int * 5, (bytes.len() * 8) as int);
            let zeros = Seq::new(pad_len as nat, |_j: int| false);
            let chunk = tail + zeros;
            lemma_bits_to_nat_concat(tail, zeros);
            lemma_bits_to_nat_zeros(pad_len as nat);
            assert(spec_bits_to_nat(chunk) == value as nat * spec_pow2(pad_len as nat));
            lemma_bits_to_nat_bound(chunk);
            lemma_pow2_small();
            assert((value as nat) * (factor as nat) < 32);
        }
        let sym: u8 = (value * factor) as u8;

        proof {
            let full_bits = spec_bytes_to_bits(bytes@);
            let tail = full_bits.subrange(out_len as int * 5, (bytes.len() * 8) as int);
            let zeros = Seq::new(pad_len as nat, |_j: int| false);
            let chunk = tail + zeros;
            assert(sym < 32u8);
            assert(sym as nat == spec_bits_to_nat(chunk));
        }

        let ch = b32_char(sym);
        let ghost old_out = out@;
        let ghost old_syms = syms;
        out[out_len] = ch;
        proof {
            syms = old_syms.push(sym);
            assert forall|k: int| 0 <= k < (out_len + 1) as int implies
                #[trigger] out@[k] == spec_b32_char(syms[k])
            by {
                if k < out_len as int {
                    assert(out@[k] == old_out[k]);
                    assert(old_out.subrange(0, out_len as int)[k] == spec_b32_char(old_syms[k]));
                    assert(syms[k] == old_syms[k]);
                } else {
                    assert(out@[k] == ch);
                    assert(syms[k] == sym);
                }
            };
            assert(out@.subrange(0, (out_len + 1) as int) =~= Seq::new(syms.len(), |k: int| spec_b32_char(syms[k])));
        }
        out_len = out_len + 1;
    }

    proof {
        let full_bits = spec_bytes_to_bits(bytes@);
        let expected_syms = spec_bits_to_symbols(full_bits);
        assert(syms.len() == expected_syms.len());
        assert forall|k: int| 0 <= k < syms.len() implies syms[k] == expected_syms[k] by {
            let start = k * 5;
            let end = start + 5;
            if end <= full_bits.len() {
                assert(syms[k] as nat == spec_bits_to_nat(full_bits.subrange(start, end)));
            } else {
                let tail = full_bits.subrange(start, full_bits.len() as int);
                let zeros = Seq::new((end - full_bits.len()) as nat, |_j: int| false);
                assert(syms[k] as nat == spec_bits_to_nat(tail + zeros));
            }
        };
        assert(syms =~= expected_syms);
        assert(out@.subrange(0, out_len as int) =~= Seq::new(syms.len(), |k: int| spec_b32_char(syms[k])));
        lemma_clean_symbols_of_encoded(syms);
        lemma_encode_decode_roundtrip(bytes@);
    }

    out_len
}

pub fn pow10_digits(digits: u32) -> (res: u32)
    requires
        MIN_TOTP_DIGITS <= digits <= MAX_TOTP_DIGITS,
    ensures
        res as nat == spec_pow10(digits as nat),
        res > 0u32,
{
    if digits == 6u32 {
        assert(spec_pow10(6) == 1_000_000) by (compute);
        1_000_000u32
    } else if digits == 7u32 {
        assert(spec_pow10(7) == 10_000_000) by (compute);
        10_000_000u32
    } else {
        assert(spec_pow10(8) == 100_000_000) by (compute);
        100_000_000u32
    }
}

pub fn hotp_dynamic_truncate(mac: &[u8], digits: u32) -> (res: Option<u32>)
    ensures
        res.is_some() <==> (mac.len() >= MIN_HMAC_LEN && MIN_TOTP_DIGITS <= digits <= MAX_TOTP_DIGITS),
        res matches Some(code) ==> {
            &&& (code as nat) < spec_pow10(digits as nat)
            &&& (code as int) == spec_rfc4226_code(mac@, digits as nat)
        },
{
    if mac.len() < MIN_HMAC_LEN || digits < MIN_TOTP_DIGITS || digits > MAX_TOTP_DIGITS {
        return None;
    }
    let last: u8 = mac[mac.len() - 1];
    let offset_u8: u8 = last & 0x0fu8;
    assert(offset_u8 <= 15u8) by (bit_vector)
        requires offset_u8 == last & 0x0fu8;
    let off: usize = offset_u8 as usize;

    let raw0: u8 = mac[off];
    let b0_u8: u8 = raw0 & 0x7fu8;
    assert(b0_u8 <= 127u8) by (bit_vector)
        requires b0_u8 == raw0 & 0x7fu8;

    let b0: u32 = b0_u8 as u32;
    let b1: u32 = mac[off + 1] as u32;
    let b2: u32 = mac[off + 2] as u32;
    let b3: u32 = mac[off + 3] as u32;

    let bin_code: u32 = b0 * 16_777_216u32 + b1 * 65_536u32 + b2 * 256u32 + b3;
    let modulus: u32 = pow10_digits(digits);
    let code: u32 = bin_code % modulus;
    Some(code)
}

proof fn lemma_parse_decimal_concat(a: Seq<u8>, b: Seq<u8>)
    requires
        forall|i: int| 0 <= i < a.len() ==> b'0' <= #[trigger] a[i] <= b'9',
        forall|i: int| 0 <= i < b.len() ==> b'0' <= #[trigger] b[i] <= b'9',
    ensures
        spec_parse_decimal(a + b) == spec_parse_decimal(a) * spec_pow10(b.len()) + spec_parse_decimal(b),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
        assert(spec_pow10(0) == 1);
        assert(spec_parse_decimal(b) == 0);
        assert(spec_parse_decimal(a) * spec_pow10(0) == spec_parse_decimal(a)) by (nonlinear_arith)
            requires spec_pow10(0) == 1;
    } else {
        let b0 = b.drop_last();
        assert forall|i: int| 0 <= i < b0.len() implies b'0' <= #[trigger] b0[i] <= b'9' by {
            assert(b0[i] == b[i]);
        };
        lemma_parse_decimal_concat(a, b0);
        assert((a + b).len() > 0);
        assert((a + b).drop_last() =~= a + b0);
        assert((a + b).last() == b.last());
        assert(b'0' <= b[b.len() - 1] <= b'9');
        let d = (b.last() - b'0') as nat;
        let p = spec_pow10(b0.len());
        assert(spec_pow10(b.len()) == 10 * p);
        assert(spec_parse_decimal(a + b) == 10 * spec_parse_decimal(a + b0) + d);
        assert(spec_parse_decimal(b) == 10 * spec_parse_decimal(b0) + d);
        assert(10 * (spec_parse_decimal(a) * p + spec_parse_decimal(b0)) == spec_parse_decimal(a) * (10 * p) + 10 * spec_parse_decimal(b0)) by (nonlinear_arith);
    }
}

pub fn format_totp_digits(code: u32, digits: u32, out: &mut [u8]) -> (ok: bool)
    ensures
        ok <==> (
            MIN_TOTP_DIGITS <= digits <= MAX_TOTP_DIGITS
            && old(out).len() >= digits as usize
            && (code as nat) < spec_pow10(digits as nat)
        ),
        ok ==> {
            &&& final(out).len() == old(out).len()
            &&& forall|i: int| 0 <= i < digits as int ==> b'0' <= #[trigger] final(out)@[i] <= b'9'
            &&& spec_parse_decimal(final(out)@.subrange(0, digits as int)) == code as nat
        },
{
    if digits < MIN_TOTP_DIGITS || digits > MAX_TOTP_DIGITS {
        return false;
    }
    let d_usize: usize = digits as usize;
    if out.len() < d_usize {
        return false;
    }
    let limit: u32 = pow10_digits(digits);
    if code >= limit {
        return false;
    }

    let mut rem: u32 = code;
    let mut pos: usize = d_usize;

    proof {
        let empty = out@.subrange(pos as int, d_usize as int);
        assert(empty =~= Seq::<u8>::empty());
        assert(spec_parse_decimal(empty) == 0);
        assert(spec_pow10(0) == 1);
        assert((rem as nat) * 1 == code as nat);
    }

    while pos > 0
        invariant
            0 <= pos <= d_usize == digits as int,
            MIN_TOTP_DIGITS <= digits <= MAX_TOTP_DIGITS,
            out.len() == old(out).len(),
            out.len() >= d_usize,
            (rem as nat) < spec_pow10(pos as nat),
            forall|k: int| pos as int <= k < d_usize as int ==> b'0' <= #[trigger] out@[k] <= b'9',
            code as nat == (rem as nat) * spec_pow10((d_usize - pos) as nat)
                + spec_parse_decimal(out@.subrange(pos as int, d_usize as int)),
        decreases pos,
    {
        let next_pos: usize = pos - 1;
        let digit: u8 = (rem % 10u32) as u8;
        let next_rem: u32 = rem / 10u32;
        let ghost old_suffix = out@.subrange(pos as int, d_usize as int);
        out[next_pos] = b'0' + digit;

        proof {
            let new_suffix = out@.subrange(next_pos as int, d_usize as int);
            let head: Seq<u8> = Seq::<u8>::empty().push((b'0' + digit) as u8);
            assert(head.len() == 1);
            assert(head.drop_last() =~= Seq::<u8>::empty());
            assert(spec_parse_decimal(head.drop_last()) == 0);
            assert(head.last() == (b'0' + digit) as u8);
            assert(new_suffix =~= head + old_suffix);
            assert(spec_parse_decimal(head) == digit as nat);
            lemma_parse_decimal_concat(head, old_suffix);
            let p_old = spec_pow10((d_usize - pos) as nat);
            let p_new = spec_pow10((d_usize - next_pos) as nat);
            assert(p_new == 10 * p_old);
            assert((rem as nat) == 10 * (next_rem as nat) + (digit as nat));
            assert(
                (10 * (next_rem as nat) + (digit as nat)) * p_old
                    == (next_rem as nat) * (10 * p_old) + (digit as nat) * p_old
            ) by (nonlinear_arith);
            assert(spec_pow10(pos as nat) == 10 * spec_pow10(next_pos as nat));
            assert((next_rem as nat) < spec_pow10(next_pos as nat)) by (nonlinear_arith)
                requires
                    (rem as nat) < 10 * spec_pow10(next_pos as nat),
                    next_rem as nat == (rem as nat) / 10;
        }

        rem = next_rem;
        pos = next_pos;
    }

    proof {
        assert(spec_pow10(0) == 1);
        assert(rem == 0u32);
    }

    true
}

pub fn hotp_code_from_mac(mac: &[u8], digits: u32, out: &mut [u8]) -> (res: usize)
    ensures
        (res > 0) <==> (
            mac.len() >= MIN_HMAC_LEN
            && MIN_TOTP_DIGITS <= digits <= MAX_TOTP_DIGITS
            && old(out).len() >= digits as usize
        ),
        res > 0 ==> {
            &&& res == digits as usize
            &&& forall|i: int| 0 <= i < res as int ==> b'0' <= #[trigger] final(out)@[i] <= b'9'
            &&& spec_parse_decimal(final(out)@.subrange(0, res as int)) as int == spec_rfc4226_code(mac@, digits as nat)
        },
{
    match hotp_dynamic_truncate(mac, digits) {
        None => 0,
        Some(code) => {
            if format_totp_digits(code, digits, out) {
                digits as usize
            } else {
                0
            }
        }
    }
}

pub fn totp_counter(now_ms: i64, period: u32) -> (res: Option<u64>)
    ensures
        res.is_some() <==> (now_ms >= 0 && MIN_TOTP_PERIOD <= period <= MAX_TOTP_PERIOD),
        res matches Some(c) ==> (c as int) == (now_ms as int) / ((period as int) * 1000),
{
    if now_ms < 0 || period < MIN_TOTP_PERIOD || period > MAX_TOTP_PERIOD {
        return None;
    }
    let step_ms: u64 = (period as u64) * 1000u64;
    Some((now_ms as u64) / step_ms)
}

pub fn validate_totp_params(key_len: usize, alg_id: u32, digits: u32, period: u32) -> (ok: bool)
    ensures
        ok <==> (
            MIN_TOTP_KEY_LEN <= key_len <= MAX_TOTP_KEY_LEN
            && alg_id <= 2u32
            && MIN_TOTP_DIGITS <= digits <= MAX_TOTP_DIGITS
            && MIN_TOTP_PERIOD <= period <= MAX_TOTP_PERIOD
        ),
{
    key_len >= MIN_TOTP_KEY_LEN
        && key_len <= MAX_TOTP_KEY_LEN
        && alg_id <= 2u32
        && digits >= MIN_TOTP_DIGITS
        && digits <= MAX_TOTP_DIGITS
        && period >= MIN_TOTP_PERIOD
        && period <= MAX_TOTP_PERIOD
}

} // verus!
