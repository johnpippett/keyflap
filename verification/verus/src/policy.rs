#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
use verus_builtin_macros::verus;

verus! {

pub const STRONG_APPROVAL_MAX_LIFETIME_MS: i64 = 60_000;
pub const MAX_APPROVAL_LIFETIME_MS: i64 = 300_000;
pub const CLOCK_SKEW_MS: i64 = 30_000;
pub const MAX_GRANT_MS: i64 = 86_400_000;
pub const HANDOFF_GRANT_MAX_MS: i64 = 420_000;

pub const KIND_WEBAUTHN_GET: u32 = 0;
pub const KIND_FILL: u32 = 1;

pub const STRONG_OK: u32 = 0;
pub const STRONG_ERR_UV_REQUIRED: u32 = 1;
pub const STRONG_ERR_LIFETIME_TOO_LONG: u32 = 2;

pub const GRANT_USE_OK: u32 = 0;
pub const GRANT_USE_ERR_GRANT_EXPIRED: u32 = 1;
pub const GRANT_USE_ERR_LIFETIME_TOO_LONG: u32 = 2;
pub const GRANT_USE_ERR_EXPIRED: u32 = 3;
pub const GRANT_USE_ERR_NOT_YET_VALID: u32 = 4;
pub const GRANT_USE_ERR_BAD_STATEMENT: u32 = 5;
pub const GRANT_USE_ERR_UV_REQUIRES_PHONE: u32 = 6;
pub const GRANT_USE_ERR_AGENT_MISMATCH: u32 = 7;
pub const GRANT_USE_ERR_KIND_MISMATCH: u32 = 8;
pub const GRANT_USE_ERR_ORIGIN_MISMATCH: u32 = 9;
pub const GRANT_USE_ERR_RP_MISMATCH: u32 = 10;
pub const GRANT_USE_ERR_CREDENTIAL_MISMATCH: u32 = 11;
pub const GRANT_USE_ERR_SCOPE_MISMATCH: u32 = 12;

pub open spec fn spec_requires_strong(
    strong_requested: bool,
    domain_high_risk: bool,
    origin_high_risk: bool,
) -> bool {
    strong_requested || domain_high_risk || origin_high_risk
}

pub open spec fn spec_strong_allowed(
    strong_requested: bool,
    domain_high_risk: bool,
    origin_high_risk: bool,
    user_verified_method: bool,
    issued_at: i64,
    expires_at: i64,
) -> bool {
    !spec_requires_strong(strong_requested, domain_high_risk, origin_high_risk)
        || (user_verified_method
            && (expires_at as int) - (issued_at as int) <= STRONG_APPROVAL_MAX_LIFETIME_MS as int)
}

pub fn check_strong_requirement(
    strong_requested: bool,
    domain_high_risk: bool,
    origin_high_risk: bool,
    user_verified_method: bool,
    issued_at: i64,
    expires_at: i64,
) -> (code: u32)
    ensures
        (code == STRONG_OK) <==> spec_strong_allowed(
            strong_requested,
            domain_high_risk,
            origin_high_risk,
            user_verified_method,
            issued_at,
            expires_at,
        ),
        (spec_requires_strong(strong_requested, domain_high_risk, origin_high_risk)
            && !user_verified_method) ==> (code == STRONG_ERR_UV_REQUIRED),
        (spec_requires_strong(strong_requested, domain_high_risk, origin_high_risk)
            && user_verified_method
            && (expires_at as int) - (issued_at as int) > STRONG_APPROVAL_MAX_LIFETIME_MS as int)
            ==> (code == STRONG_ERR_LIFETIME_TOO_LONG),
{
    if !strong_requested && !domain_high_risk && !origin_high_risk {
        return STRONG_OK;
    }
    if !user_verified_method {
        return STRONG_ERR_UV_REQUIRED;
    }
    let lifetime: i128 = (expires_at as i128) - (issued_at as i128);
    if lifetime > (STRONG_APPROVAL_MAX_LIFETIME_MS as i128) {
        return STRONG_ERR_LIFETIME_TOO_LONG;
    }
    STRONG_OK
}

pub open spec fn spec_grant_creation_allowed(
    method_is_grant: bool,
    kind: u32,
    scope_non_empty: bool,
    has_credential_id: bool,
    strong_requested: bool,
    domain_high_risk: bool,
    origin_high_risk: bool,
    issued_at: i64,
    until: i64,
    is_handoff: bool,
) -> bool {
    let max_window: int = if is_handoff {
        HANDOFF_GRANT_MAX_MS as int
    } else {
        MAX_GRANT_MS as int
    };
    !method_is_grant
        && (kind == KIND_WEBAUTHN_GET || (kind == KIND_FILL && scope_non_empty))
        && has_credential_id
        && !strong_requested
        && !domain_high_risk
        && !origin_high_risk
        && (until as int) > (issued_at as int)
        && (until as int) - (issued_at as int) <= max_window
}

pub fn check_grant_creation(
    method_is_grant: bool,
    kind: u32,
    scope_non_empty: bool,
    has_credential_id: bool,
    strong_requested: bool,
    domain_high_risk: bool,
    origin_high_risk: bool,
    issued_at: i64,
    until: i64,
    is_handoff: bool,
) -> (allowed: bool)
    ensures
        allowed <==> spec_grant_creation_allowed(
            method_is_grant,
            kind,
            scope_non_empty,
            has_credential_id,
            strong_requested,
            domain_high_risk,
            origin_high_risk,
            issued_at,
            until,
            is_handoff,
        ),
        (strong_requested || domain_high_risk || origin_high_risk) ==> !allowed,
        method_is_grant ==> !allowed,
        !has_credential_id ==> !allowed,
{
    if method_is_grant {
        return false;
    }
    if kind != KIND_WEBAUTHN_GET && kind != KIND_FILL {
        return false;
    }
    if kind == KIND_FILL && !scope_non_empty {
        return false;
    }
    if !has_credential_id {
        return false;
    }
    if strong_requested || domain_high_risk || origin_high_risk {
        return false;
    }
    let window: i128 = (until as i128) - (issued_at as i128);
    let max_window: i128 = if is_handoff {
        HANDOFF_GRANT_MAX_MS as i128
    } else {
        MAX_GRANT_MS as i128
    };
    window > 0 && window <= max_window
}

pub open spec fn spec_grant_use_allowed(
    now: i64,
    grant_until: i64,
    issued_at: i64,
    expires_at: i64,
    has_disallowed_extras: bool,
    user_verified_flag: bool,
    agent_matches: bool,
    kind_matches: bool,
    origin_matches: bool,
    rp_matches: bool,
    credential_matches: bool,
    scope_matches: bool,
) -> bool {
    (now as int) <= (grant_until as int)
        && (expires_at as int) - (issued_at as int) <= MAX_APPROVAL_LIFETIME_MS as int
        && (now as int) <= (expires_at as int)
        && (now as int) + (CLOCK_SKEW_MS as int) >= (issued_at as int)
        && !has_disallowed_extras
        && !user_verified_flag
        && agent_matches
        && kind_matches
        && origin_matches
        && rp_matches
        && credential_matches
        && scope_matches
}

pub fn check_grant_use(
    now: i64,
    grant_until: i64,
    issued_at: i64,
    expires_at: i64,
    has_disallowed_extras: bool,
    user_verified_flag: bool,
    agent_matches: bool,
    kind_matches: bool,
    origin_matches: bool,
    rp_matches: bool,
    credential_matches: bool,
    scope_matches: bool,
) -> (code: u32)
    ensures
        (code == GRANT_USE_OK) <==> spec_grant_use_allowed(
            now,
            grant_until,
            issued_at,
            expires_at,
            has_disallowed_extras,
            user_verified_flag,
            agent_matches,
            kind_matches,
            origin_matches,
            rp_matches,
            credential_matches,
            scope_matches,
        ),
        (now as int > grant_until as int) ==> (code == GRANT_USE_ERR_GRANT_EXPIRED),
        user_verified_flag ==> (code != GRANT_USE_OK),
        has_disallowed_extras ==> (code != GRANT_USE_OK),
        (!agent_matches || !kind_matches || !origin_matches || !rp_matches || !credential_matches || !scope_matches)
            ==> (code != GRANT_USE_OK),
{
    if now > grant_until {
        return GRANT_USE_ERR_GRANT_EXPIRED;
    }
    if (expires_at as i128) - (issued_at as i128) > (MAX_APPROVAL_LIFETIME_MS as i128) {
        return GRANT_USE_ERR_LIFETIME_TOO_LONG;
    }
    if now > expires_at {
        return GRANT_USE_ERR_EXPIRED;
    }
    if (now as i128) + (CLOCK_SKEW_MS as i128) < (issued_at as i128) {
        return GRANT_USE_ERR_NOT_YET_VALID;
    }
    if has_disallowed_extras {
        return GRANT_USE_ERR_BAD_STATEMENT;
    }
    if user_verified_flag {
        return GRANT_USE_ERR_UV_REQUIRES_PHONE;
    }
    if !agent_matches {
        return GRANT_USE_ERR_AGENT_MISMATCH;
    }
    if !kind_matches {
        return GRANT_USE_ERR_KIND_MISMATCH;
    }
    if !origin_matches {
        return GRANT_USE_ERR_ORIGIN_MISMATCH;
    }
    if !rp_matches {
        return GRANT_USE_ERR_RP_MISMATCH;
    }
    if !credential_matches {
        return GRANT_USE_ERR_CREDENTIAL_MISMATCH;
    }
    if !scope_matches {
        return GRANT_USE_ERR_SCOPE_MISMATCH;
    }
    GRANT_USE_OK
}

pub open spec fn spec_host_matches_entry(host: Seq<u8>, entry: Seq<u8>) -> bool {
    entry.len() > 0
        && (host =~= entry
            || (host.len() > entry.len()
                && host[(host.len() - entry.len() - 1) as int] == b'.'
                && host.subrange((host.len() - entry.len()) as int, host.len() as int) =~= entry))
}

pub fn host_matches_risk_entry(host: &[u8], entry: &[u8]) -> (matched: bool)
    ensures
        matched <==> spec_host_matches_entry(host@, entry@),
{
    if entry.len() == 0 || host.len() < entry.len() {
        return false;
    }
    let start: usize = host.len() - entry.len();
    if start > 0 && host[start - 1] != b'.' {
        return false;
    }
    let mut i: usize = 0;
    while i < entry.len()
        invariant
            0 <= i <= entry.len() <= host.len(),
            start == host.len() - entry.len(),
            start > 0 ==> host@[start - 1] == b'.',
            forall|k: int| 0 <= k < i as int ==> host@[start as int + k] == entry@[k],
        decreases entry.len() - i,
    {
        if host[start + i] != entry[i] {
            return false;
        }
        i = i + 1;
    }
    proof {
        assert(host@.subrange(start as int, host@.len() as int) =~= entry@);
        if start == 0 {
            assert(host@ =~= entry@);
        }
    }
    true
}

} // verus!
