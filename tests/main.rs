//! The one integration-test binary of this crate: every file beside this one is a module of it,
//! so the test step links one executable instead of one per file.

mod adversary_api_writes_no_redirect;
mod adversary_artifact;
mod adversary_bot_git_ssl_env;
mod adversary_bot_verbs;
mod adversary_ci_fetch;
mod adversary_ci_policy;
mod adversary_dbc;
mod adversary_delete_branch_lease;
mod adversary_get_retry;
mod adversary_hex_paths;
mod adversary_line_memory;
mod adversary_merge_baseline;
mod adversary_protection_writes;
mod adversary_protection_writes_2;
mod adversary_published_merge;
mod adversary_review_followups;
mod adversary_scan_batches;
mod adversary_token_env_error_value;
mod adversary_wrapped_lines;
mod api_protection_writes;
mod api_writes_no_redirect;
mod artifact;
mod bot_delete_branch;
mod bot_git_ssl_env;
mod bot_routes;
mod bot_verbs;
mod ci_policy;
mod delivery_refusals;
mod exception_personal_paths;
#[path = "support/formats.rs"]
mod formats;
mod install_defaults;
mod policy_publish;
mod published_merge;
mod review_refusal_causes;
mod scan_batches;
mod security;
mod security_api_writes_no_redirect;
mod security_bot_git_ssl_env;
mod security_bot_verbs;
mod security_ci_fetch;
mod security_dbc;
mod security_delete_branch_lease;
mod security_merge_baseline;
mod security_protection_writes;
mod security_scan_batches;
mod security_token_env_error_value;
mod token_env_error_value;

/// The name libtest gives the test `name` of the module `module` (its `module_path!()`): the
/// module path without the crate, then `name`. A test that runs one test of this binary in a
/// child process passes it with `--exact`, which matches nothing unless the name is whole.
pub fn test_name(module: &str, name: &str) -> String {
    let (_, path) = module
        .split_once("::")
        .expect("a test function lives in a module of this binary");
    format!("{path}::{name}")
}
