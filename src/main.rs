use anyhow::{Context, Result, bail, ensure};
use b10x_gates::{
    archive, artifact,
    delivery::{self, Github},
    evidence::{self, Receipt},
    git::{Git, Unit},
    hooks,
    policy::{self, Policy},
    scan::{self, Gitleaks, SecretFinding, SecretScanner},
    secret_env, zip,
};
use clap::{Parser, Subcommand};
use std::{collections::BTreeMap, fs, path::PathBuf};

/// Counts the scanner's invocations: one for each batch a check scans.
struct Invocations<'a> {
    scanner: &'a mut dyn SecretScanner,
    count: usize,
}

impl SecretScanner for Invocations<'_> {
    fn scan(&mut self, units: &[Unit]) -> Result<Vec<SecretFinding>> {
        self.count += 1;
        self.scanner.scan(units)
    }
}

#[derive(Parser)]
#[command(
    version,
    about = "Common security checks, signed Git evidence, and bot delivery"
)]
struct Args {
    #[arg(long, global = true, default_value = ".")]
    repo: PathBuf,
    #[arg(long, global = true, env = "B10X_GATES_POLICY")]
    policy: Option<PathBuf>,
    #[arg(long, global = true, env = "B10X_GATES_KEY")]
    key: Option<PathBuf>,
    #[arg(long, global = true, env = "B10X_GATES_GITLEAKS")]
    gitleaks: Option<PathBuf>,
    #[arg(long, global = true)]
    repository: Option<String>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Run this repository's correctness, formatter and linter gate.
    Gate,
    /// Scan all new commits since the trusted adoption baseline and sign a receipt.
    Check {
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        receipt: PathBuf,
    },
    /// Verify a receipt without invoking scanners.
    Verify {
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        receipt: PathBuf,
    },
    /// Verify retained evidence, optionally push, and publish its bot check.
    Publish {
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        remote_ref: Option<String>,
    },
    /// Install coordinated hooks; retire an old pre-push guard only by exact digest.
    Install {
        #[arg(long)]
        retire_pre_push_sha256: Option<String>,
    },
    /// Report findings in the baseline tree separately from new-change admission.
    Audit {
        #[arg(long)]
        output: PathBuf,
    },
    /// Generate a protected Ed25519 key. An administrator must enroll the printed public key.
    Keygen {
        #[arg(long)]
        output: PathBuf,
    },
    /// Run a Git operation under the existing organization bot App.
    Bot {
        #[arg(last = true, required = true)]
        args: Vec<String>,
    },
    /// Run GitHub delivery commands with the bot token confined to the child environment.
    Gh {
        #[arg(last = true, required = true)]
        args: Vec<String>,
    },
    /// Invoke a bot-authenticated GitHub API operation using JSON files, never tokens in argv.
    Api {
        #[arg(long)]
        method: String,
        #[arg(long)]
        path: String,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify reusable evidence or run scanners on candidate Git objects in a fresh bare store.
    Ci {
        #[arg(long, env = "GITHUB_EVENT_PATH")]
        event: PathBuf,
        #[arg(long)]
        objects: PathBuf,
    },
    /// Refuse a file that breaks a private rule, for content published outside Git. A binary
    /// file (a NUL in its first 8,192 bytes) is read by its runs of text of six bytes or more.
    ScanText {
        #[arg(required = true)]
        path: Vec<PathBuf>,
    },
    /// Validate and scan a supported executable release artifact without executing it.
    ScanArtifact {
        #[arg(required = true)]
        path: PathBuf,
    },
    /// Edit the trusted policy itself.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Download and verify the pinned published Gitleaks archive for this platform.
    Bootstrap {
        #[arg(long)]
        directory: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Admit reported findings as exceptions, appended to the policy for review as a diff.
    Except {
        /// A findings report, as written by `audit --output`.
        #[arg(long)]
        findings: PathBuf,
        /// Keep only these rules. Default: every rule in the report.
        #[arg(long)]
        rule: Vec<String>,
        /// Keep only these locations. Default: every location in the report.
        #[arg(long)]
        location: Vec<String>,
        /// Bind the content but not the line, so an insertion above does not
        /// re-break the exception.
        #[arg(long)]
        any_line: bool,
        /// Bind the location but not the content, for a tree regenerated on every
        /// build where no digest survives the next run.
        #[arg(long)]
        any_content: bool,
    },
    /// Publish `origin/main:policy.json` of the policy repository to the CI secrets. A dry
    /// run by default: prints the commit, each target and its size.
    Publish {
        /// The policy repository. Default: the directory of `--policy`.
        #[arg(long)]
        policy_repository: Option<PathBuf>,
        /// The targets file. Default: `<configuration home>/b10x/gates/publish.json`, or,
        /// when it is absent, only the organization secret `B10X_GATES_POLICY_GZ`.
        #[arg(long)]
        targets: Option<PathBuf>,
        /// The record of the last published policy commit. Default:
        /// `<state home>/b10x/gates/policy-published`.
        #[arg(long)]
        marker: Option<PathBuf>,
        /// Write the secrets with `gh secret set` and read them back.
        #[arg(long)]
        apply: bool,
        /// Publish even when the policy commit is the one last published.
        #[arg(long)]
        force: bool,
    },
}

fn main() {
    let result = if let Some(name) = hooks::invoked() {
        hooks::run(&name, &std::env::args().skip(1).collect::<Vec<_>>())
    } else {
        execute(Args::parse())
    };
    if let Err(error) = result {
        eprintln!("b10x-gates: {error}");
        std::process::exit(1);
    }
}

/// Name the input a refusal is about and the flag or variable that supplies it, so the
/// caller can close the refusal instead of routing around it. `arg` is the clap argument id;
/// its `env` attribute is `B10X_GATES_` plus the id in upper case.
fn named_input(
    error: anyhow::Error,
    what: &str,
    path: &std::path::Path,
    arg: &str,
) -> anyhow::Error {
    anyhow::anyhow!(
        "{what} at {}: {error}; pass --{arg} or set B10X_GATES_{}",
        path.display(),
        arg.to_uppercase()
    )
}

fn load_policy(path: &std::path::Path) -> Result<Policy> {
    Policy::load(path).map_err(|e| named_input(e, "trusted policy", path, "policy"))
}

fn execute(args: Args) -> Result<()> {
    if matches!(args.command, Action::Gate) {
        let scanner = args
            .gitleaks
            .unwrap_or(policy::root()?.join("bin/gitleaks"));
        if !scanner.is_file() {
            bootstrap(scanner.parent().context("scanner directory missing")?)?;
        }
        let scanner = fs::canonicalize(scanner)?;
        test_step(&args.repo, &scanner)?;
        for command in [
            vec!["fmt", "--all", "--check"],
            vec![
                "clippy",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
        ] {
            let status = std::process::Command::new("cargo")
                .current_dir(&args.repo)
                .args(command)
                .env("B10X_GATES_GITLEAKS", &scanner)
                .status()?;
            ensure!(status.success(), "Gates correctness gate failed");
        }
        return Ok(());
    }
    if let Action::Keygen { output } = &args.command {
        println!("{}", evidence::generate_key(output)?);
        return Ok(());
    }
    if let Action::Bootstrap { directory } = &args.command {
        bootstrap(directory)?;
        println!("pinned Gitleaks installed");
        return Ok(());
    }
    if let Action::Bot { args: command } = &args.command {
        // `delete-branch` reads its repository from `--repository` or the installed
        // hooks' configuration, before the check and before any credential is minted.
        let repository = if command.first().is_some_and(|verb| verb == "delete-branch") {
            b10x_gates::bot_args::delete_branch_repository(&args.repo, args.repository.as_deref())?
        } else {
            args.repository.clone()
        };
        // Refuse an unsupported operation before any credential is minted.
        b10x_gates::bot_args::check(command, repository.as_deref())?;
        if command.first().is_some_and(|verb| verb == "delete-branch") {
            // Checked through the REST API as the App, then deleted by a Git push that
            // carries the checked tip; the shape was refused above.
            let deletion = b10x_gates::bot_args::delete_branch(command, repository.as_deref())?;
            println!(
                "{}",
                delivery::delete_remote_branch(&Github::bot()?, &deletion)?
            );
            return Ok(());
        }
        if command
            .first()
            .is_some_and(|verb| verb == "merge" || verb == "revert")
        {
            // Neither reaches the network, so no credential is minted: the bot runs
            // them token-free, refusing what the repository state refuses first.
            return delivery::bot_git(&args.repo, command, None);
        }
        return Github::bot()?.git(&args.repo, command);
    }
    if let Action::Gh { args: command } = &args.command {
        // A pull request body, an issue comment and a release note are published
        // content that no Git hook ever sees. Scan before the child is spawned.
        // An option that names a file publishes the file, not its path. Scan what
        // is sent; a scratch path under the home directory is not the content.
        const FILE_OPTIONS: [&str; 3] = ["--body-file", "--notes-file", "--input"];
        // `gates.delivery.BotApi`: a ruleset or branch protection change is refused before
        // the policy is read and before a token is minted. Files are read where `gh`
        // reads them, against `--repo`.
        if command.first().is_some_and(|verb| verb == "api")
            && let Some(refusal) = b10x_gates::protection::gh_api_refusal(command, |name| {
                let path = std::path::Path::new(name);
                fs::read(if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    args.repo.join(path)
                })
            })
        {
            bail!("{refusal}");
        }
        let matchers = matchers(args.policy.as_deref())?;
        let local = local_directories(command);
        // An option the asset scan does not know admits no asset: every word is scanned as
        // text as before, and the command is refused after that scan.
        let (assets, unknown) = match release_assets(command) {
            Ok(assets) => (assets, None),
            Err(error) => (Vec::new(), Some(error)),
        };
        let mut previous: Option<&str> = None;
        for (i, argument) in command.iter().enumerate() {
            if assets.contains(&i) {
                scan_asset(&args, &matchers, i, argument)?;
                previous = Some(argument);
                continue;
            }
            let named = previous.is_some_and(|p| FILE_OPTIONS.contains(&p));
            // `gh` resolves a relative path against its own working directory, which is
            // `--repo`. Read it the same way, or a relative notes file is unreadable here
            // and perfectly readable to the child.
            let bytes = if named {
                let path = std::path::Path::new(argument);
                let resolved = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    args.repo.join(path)
                };
                fs::read(&resolved)
                    .or_else(|_| fs::read(path))
                    .with_context(|| format!("argument {} unreadable", i + 1))?
            } else {
                argument.as_bytes().to_vec()
            };
            let mut broken = matchers.text(&bytes);
            if local.contains(&i) {
                // `gh` writes the artifact to this directory and sends the path nowhere:
                // a home directory here is not published. Every other rule still holds.
                broken.retain(|(_, rule)| *rule != "personal-paths");
            }
            refuse_broken(
                &if named {
                    format!("argument {}, the file it names,", i + 1)
                } else {
                    format!("argument {}", i + 1)
                },
                &broken,
            )?;
            previous = Some(argument);
        }
        if let Some(error) = unknown {
            return Err(error);
        }
        return Github::bot()?.gh(&args.repo, command);
    }
    if let Action::Api {
        method,
        path,
        input,
        output,
    } = &args.command
    {
        let raw = input.as_ref().map(fs::read).transpose()?;
        // `gates.delivery.BotApi`: a ruleset or branch protection change is refused before
        // the policy is read and before a token is minted.
        if let Some(refusal) = b10x_gates::protection::protection_write(
            method,
            path,
            raw.as_deref().unwrap_or_default(),
        ) {
            bail!("{refusal}");
        }
        if let Some(raw) = &raw {
            refuse(
                &matchers(args.policy.as_deref())?,
                &input
                    .as_ref()
                    .map_or_else(String::new, |p| p.display().to_string()),
                raw,
            )?;
        }
        let body = raw
            .map(|v| serde_json::from_slice::<serde_json::Value>(&v))
            .transpose()?;
        // Refuse an unusable output before the request, so a write that succeeds
        // remotely is never followed by a refusal the caller would retry.
        policy::output_directory(output)?;
        let (status, response) = Github::bot()?
            .api_response(method.parse()?, path, body.as_ref())
            .map_err(|error| api_failure(error, args.policy.as_deref()))?;
        let written = serde_json::to_vec(&response)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| policy::private_write(output, &bytes));
        let vetted = match written {
            Ok(()) => None,
            Err(_) => matchers(args.policy.as_deref()).ok(),
        };
        let report = delivery::api_success_report(
            status.as_u16(),
            &response,
            output,
            written,
            vetted.as_ref(),
        )?;
        println!("{}", report.stdout);
        if let Some(stderr) = report.stderr {
            eprintln!("b10x-gates: {stderr}");
        }
        return Ok(());
    }
    if let Action::ScanText { path } = &args.command {
        let matchers = matchers(args.policy.as_deref())?;
        for file in path {
            refuse_content(&matchers, &file.display().to_string(), &fs::read(file)?)?;
        }
        println!("{} file(s) carry no private rule", path.len());
        return Ok(());
    }
    if let Action::ScanArtifact { path } = &args.command {
        let root = policy::root()?;
        let policy_path = args.policy.unwrap_or_else(|| root.join("policy.json"));
        let scanner_path = args.gitleaks.unwrap_or_else(|| root.join("bin/gitleaks"));
        let report = artifact::validate(
            path,
            &load_policy(&policy_path)?,
            &mut Gitleaks {
                binary: scanner_path,
            },
        )?;
        println!(
            "artifact valid; format={}; sha256={}; input_bytes={}; privacy_bytes={}; extracted_bytes={}; sections={}; scanner_invocations=1",
            report.format,
            report.sha256,
            report.input_bytes,
            report.privacy_bytes,
            report.extracted_bytes,
            report.sections
        );
        return Ok(());
    }
    if let Action::Install {
        retire_pre_push_sha256,
    } = &args.command
    {
        // `gates.delivery.InstallHooks`: a flag or its environment variable wins; a
        // reinstall takes what is missing from the installed hooks' configuration; a
        // first install keeps the defaults under the configuration home. The
        // configuration is read only when the repository or the policy is not named,
        // so naming both always installs past a left-behind or untrusted one.
        let root = policy::root()?;
        let installed = if args.repository.is_none() || args.policy.is_none() {
            b10x_gates::bot_args::installed_configuration(
                &args.repo,
                "install",
                "pass --repository <owner>/<repo> and --policy <path>",
            )?
        } else {
            None
        };
        if let (Some(named), Some(config)) = (&args.repository, &installed)
            && *named != config.repository
        {
            bail!(
                "install: --repository names {named}, but the installed hook configuration \
                 (<git common dir>/b10x-gates-hooks/config.json) names {}; its policy, key \
                 and scanner are trusted only for that repository: pass --policy <path> to \
                 install for {named}, or reinstall for {} without --repository",
                config.repository,
                config.repository
            );
        }
        let Some(repository) = args
            .repository
            .or_else(|| installed.as_ref().map(|c| c.repository.clone()))
        else {
            bail!(
                "install needs a repository: pass --repository <owner>/<repo>, or rerun \
                 install in a repository whose installed hook configuration \
                 (<git common dir>/b10x-gates-hooks/config.json) names one; none is installed here"
            );
        };
        let (policy_path, policy) = match (args.policy, &installed) {
            (Some(path), _) => {
                let policy = load_policy(&path)?;
                (path, policy)
            }
            (None, Some(config)) => {
                let policy = Policy::load(&config.policy).map_err(|e| {
                    anyhow::anyhow!(
                        "trusted policy at {}, named by the installed hook configuration: {e}; \
                         pass --policy or set B10X_GATES_POLICY",
                        config.policy.display()
                    )
                })?;
                (config.policy.clone(), policy)
            }
            (None, None) => {
                let path = root.join("policy.json");
                let policy = Policy::load(&path).map_err(|e| {
                    anyhow::anyhow!(
                        "trusted policy at {}: {e}; pass --policy or set B10X_GATES_POLICY, or \
                         rerun install in a repository whose installed hook configuration names \
                         one; none is installed here",
                        path.display()
                    )
                })?;
                (path, policy)
            }
        };
        policy.repository(&repository)?;
        let installed_key = installed.as_ref().map(|c| c.key.clone());
        let installed_scanner = installed.map(|c| c.scanner);
        hooks::install(
            &args.repo,
            hooks::Config {
                repository,
                policy: policy_path,
                key: args
                    .key
                    .or(installed_key)
                    .unwrap_or_else(|| root.join("signing-key")),
                scanner: args
                    .gitleaks
                    .or(installed_scanner)
                    .unwrap_or_else(|| root.join("bin/gitleaks")),
                previous: BTreeMap::new(),
                retired_pre_push_digest: None,
                installed_version: String::new(),
            },
            retire_pre_push_sha256.as_deref(),
        )?;
        println!("coordinated hooks installed");
        return Ok(());
    }
    if let Action::Policy {
        action:
            PolicyAction::Publish {
                policy_repository,
                targets,
                marker,
                apply,
                force,
            },
    } = &args.command
    {
        let repository = match (policy_repository, &args.policy) {
            (Some(path), _) => path.clone(),
            (None, Some(policy)) => policy
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), PathBuf::from),
            (None, None) => bail!(
                "policy publish needs the policy repository: pass --policy-repository, or \
                 --policy/B10X_GATES_POLICY naming its policy.json"
            ),
        };
        return b10x_gates::publish::publish(&b10x_gates::publish::Options {
            repository,
            targets: targets.clone(),
            marker: marker.clone(),
            apply: *apply,
            force: *force,
        });
    }
    let root = policy::root()?;
    let policy_path = args.policy.unwrap_or_else(|| root.join("policy.json"));
    let key_path = args.key.unwrap_or_else(|| root.join("signing-key"));
    let scanner_path = args.gitleaks.unwrap_or_else(|| root.join("bin/gitleaks"));
    let policy = if matches!(args.command, Action::Ci { .. }) {
        let compressed = secret_env::optional("B10X_GATES_POLICY_GZ")?;
        let json = secret_env::optional("B10X_GATES_POLICY_JSON")?;
        match policy::ci_policy(compressed.as_deref(), json.as_deref())? {
            Some((policy, _)) => policy,
            None => load_policy(&policy_path)?,
        }
    } else {
        load_policy(&policy_path)?
    };
    let mut scanner = Gitleaks {
        binary: scanner_path.clone(),
    };
    if let Action::Ci { event, objects } = &args.command {
        // Read before the fetch, so a run without a usable workflow token fetches nothing.
        let token = secret_env::required("GITHUB_TOKEN")?;
        let (_, candidate) = delivery::ci_candidate(&policy, event, objects)?;
        let github = Github::from_token(token)?;
        let receipts = github
            .receipts(&candidate.binding.repository, &candidate.binding.head)
            .unwrap_or_default();
        let valid = receipts
            .iter()
            .find(|r| evidence::verify(&policy, &candidate, r).is_ok());
        let mut counted = Invocations {
            scanner: &mut scanner,
            count: 0,
        };
        let reused = evidence::reuse_or_scan(&policy, &candidate, valid, &mut counted)?;
        println!(
            "common checks passed; evidence_reused={reused}; scanner_invocations={}",
            counted.count
        );
        return Ok(());
    }
    if let Action::Policy { action } = &args.command {
        let PolicyAction::Except {
            findings,
            rule,
            location,
            any_line,
            any_content,
        } = action
        else {
            unreachable!("policy publish returns before the policy is loaded");
        };
        let reported: Vec<scan::Finding> = serde_json::from_slice(&fs::read(findings)?)
            .map_err(|_| anyhow::anyhow!("findings report format invalid"))?;
        let repository = args.repository.context("--repository is required")?;
        policy.repository(&repository)?;
        let mut edited = policy.clone();
        let mut added = 0usize;
        for finding in reported {
            if !rule.is_empty() && !rule.contains(&finding.rule) {
                continue;
            }
            if !location.is_empty() && !location.contains(&finding.location) {
                continue;
            }
            let exception = policy::Exception {
                repository: repository.clone(),
                rule: finding.rule,
                location: finding.location,
                content_sha256: if *any_content {
                    String::new()
                } else {
                    finding.content_sha256
                },
                line: if *any_line { 0 } else { finding.line },
            };
            if edited.exceptions.iter().any(|e| {
                e.repository == exception.repository
                    && e.rule == exception.rule
                    && e.location == exception.location
                    && e.content_sha256 == exception.content_sha256
                    && e.line == exception.line
            }) {
                continue;
            }
            edited.exceptions.push(exception);
            added += 1;
        }
        edited.exceptions.sort_by(|a, b| {
            (&a.repository, &a.location, a.line, &a.rule).cmp(&(
                &b.repository,
                &b.location,
                b.line,
                &b.rule,
            ))
        });
        edited.validate()?;
        let mut bytes = serde_json::to_vec_pretty(&edited)?;
        bytes.push(b'\n');
        policy::private_write(&policy_path, &bytes)?;
        println!("{added} exception(s) added; review the policy diff before committing");
        return Ok(());
    }
    let repository = args.repository.context("--repository is required")?;
    policy.repository(&repository)?;
    let git = Git::new(&args.repo)?;
    if let Action::Audit { output } = &args.command {
        let units = git.historical(&policy.repository(&repository)?.baseline)?;
        let report = scan::run_batches(&policy, &repository, &units, &mut scanner)?;
        policy::private_write(output, &serde_json::to_vec(&report.findings)?)?;
        println!(
            "historical baseline: {} finding(s); detailed report retained locally",
            report.findings.len()
        );
        return Ok(());
    }
    let (head, tags, receipt_path) = match &args.command {
        Action::Check { head, tag, receipt }
        | Action::Verify { head, tag, receipt }
        | Action::Publish {
            head, tag, receipt, ..
        } => (head, tag, receipt),
        _ => unreachable!(),
    };
    let head = git.resolve(head)?;
    let candidate = git.candidate(&policy, &repository, &head, tags)?;
    match &args.command {
        Action::Check { .. } => {
            // The receipt at `--receipt` first, then every receipt the pre-push hook retained.
            let mut retained: Vec<Receipt> = fs::read(receipt_path)
                .ok()
                .and_then(|v| serde_json::from_slice::<Receipt>(&v).ok())
                .into_iter()
                .collect();
            let held = !retained.is_empty();
            retained.extend(evidence::retained_in(&hooks::directory(&git)?));
            match retained
                .iter()
                .position(|r| evidence::verify(&policy, &candidate, r).is_ok())
            {
                Some(found) => {
                    if !(held && found == 0) {
                        policy::private_write(
                            receipt_path,
                            &serde_json::to_vec(&retained[found])?,
                        )?;
                    }
                    println!("valid retained receipt reused; scanner_invocations=0");
                }
                None => {
                    let key = evidence::read_key(&key_path)
                        .map_err(|e| named_input(e, "signing key", &key_path, "key"))?;
                    let checked = evidence::check_reusing(
                        &policy,
                        &git,
                        &candidate,
                        &retained,
                        &key,
                        &mut scanner,
                    )?;
                    policy::private_write(receipt_path, &serde_json::to_vec(&checked.receipt)?)?;
                    match &checked.reused {
                        Some(ancestor) => println!(
                            "common checks passed; receipt for ancestor {ancestor} reused; \
                             scanned_commits={} of {}; signed receipt retained",
                            checked.scanned_commits,
                            candidate.binding.commits.len()
                        ),
                        None => println!(
                            "common checks passed; scanned_commits={}; signed receipt retained",
                            checked.scanned_commits
                        ),
                    }
                }
            }
        }
        Action::Verify { .. } | Action::Publish { .. } => {
            let receipt: Receipt = serde_json::from_slice(&fs::read(receipt_path)?)
                .map_err(|_| anyhow::anyhow!("receipt format invalid"))?;
            evidence::verify(&policy, &candidate, &receipt)?;
            if let Action::Publish { remote_ref, .. } = &args.command {
                let github = Github::bot()?;
                b10x_gates::delivery::verify_publication(
                    &git,
                    &policy,
                    &repository,
                    &head,
                    &github,
                )?;
                if let Some(remote_ref) = remote_ref {
                    ensure!(
                        remote_ref.starts_with("refs/heads/")
                            && !remote_ref.contains(':')
                            && !remote_ref.contains(".."),
                        "publish requires a branch ref"
                    );
                    github.git(
                        &args.repo,
                        &[
                            "push".into(),
                            format!("https://github.com/{repository}.git"),
                            format!("{head}:{remote_ref}"),
                        ],
                    )?;
                }
                println!("{}", github.publish(&policy, &candidate, &receipt)?);
            } else {
                println!("receipt valid; scanner_invocations=0");
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// The positions in `gh run download` arguments that name the local directory the
/// artifact is written to: the value of `--dir` or `-D`, or a whole `--dir=<path>`.
/// `gh` writes there and sends the path nowhere. Only when `run download` are the first
/// two words; the value of another option of it is skipped, so a `--dir` there is not
/// taken for the option, and nothing after `--` counts.
fn local_directories(command: &[String]) -> Vec<usize> {
    const VALUED: [&str; 6] = ["--name", "-n", "--pattern", "-p", "--repo", "-R"];
    let mut found = Vec::new();
    if !(command.first().is_some_and(|word| word == "run")
        && command.get(1).is_some_and(|word| word == "download"))
    {
        return found;
    }
    let mut i = 2;
    while let Some(argument) = command.get(i) {
        match argument.as_str() {
            "--" => break,
            "--dir" | "-D" => {
                found.push(i + 1);
                i += 1;
            }
            other if other.starts_with("--dir=") => found.push(i),
            other if VALUED.contains(&other) => i += 1,
            _ => {}
        }
        i += 1;
    }
    found
}

/// The positions of the asset arguments of `gh release create` and `gh release upload`:
/// every positional word after the first, which is the tag. Only when `release create` or
/// `release upload` are the first two words. Words are read as `gh` (pflag) reads them: an
/// option that takes a value takes the next word whatever it starts with, unless the value
/// is attached (`--title=v`, `-tv`, `-t=v`); a boolean option takes none; after `--` every
/// word is positional. An option not known here is refused: how `gh` reads the word after
/// it cannot be told, so neither can which words are assets.
fn release_assets(command: &[String]) -> Result<Vec<usize>> {
    /// Long options with a value, long boolean options, short options with a value, short
    /// boolean options: `gh release create --help` and `gh release upload --help`.
    type Options = (
        &'static [&'static str],
        &'static [&'static str],
        &'static str,
        &'static str,
    );
    const CREATE: Options = (
        &[
            "notes",
            "notes-file",
            "title",
            "target",
            "repo",
            "discussion-category",
            "notes-start-tag",
        ],
        &[
            "draft",
            "prerelease",
            "verify-tag",
            "generate-notes",
            "latest",
            "notes-from-tag",
            "fail-on-no-commits",
            "help",
        ],
        "nFtR",
        "dph",
    );
    const UPLOAD: Options = (&["repo"], &["clobber", "help"], "R", "h");
    if command.first().is_none_or(|word| word != "release") {
        return Ok(Vec::new());
    }
    let Some((verb, (valued, flags, short_valued, short_flags))) =
        command.get(1).and_then(|verb| match verb.as_str() {
            "create" => Some(("create", CREATE)),
            "upload" => Some(("upload", UPLOAD)),
            _ => None,
        })
    else {
        return Ok(Vec::new());
    };
    let unknown = |i: usize| {
        anyhow::anyhow!(
            "argument {} is an option the asset scan does not know; `gh release {verb}` may \
             read the next word as its value or as an asset, so it is not judged",
            i + 1
        )
    };
    let mut assets = Vec::new();
    let (mut positional, mut options, mut i) = (0usize, true, 2);
    while let Some(word) = command.get(i) {
        if options && word == "--" {
            options = false;
        } else if let Some(long) = word.strip_prefix("--").filter(|_| options) {
            let (name, attached) = long
                .split_once('=')
                .map_or((long, false), |(n, _)| (n, true));
            if valued.contains(&name) {
                if !attached {
                    i += 1;
                }
            } else if !flags.contains(&name) {
                return Err(unknown(i));
            }
        } else if let Some(mut rest) = word
            .strip_prefix('-')
            .filter(|rest| options && !rest.is_empty())
        {
            while let Some(short) = rest.chars().next() {
                let after = &rest[short.len_utf8()..];
                let takes_value = short_valued.contains(short);
                if !takes_value && !short_flags.contains(short) {
                    return Err(unknown(i));
                }
                if after.starts_with('=') {
                    break;
                }
                if takes_value {
                    if after.is_empty() {
                        i += 1;
                    }
                    break;
                }
                rest = after;
            }
        } else {
            if positional > 0 {
                assets.push(i);
            }
            positional += 1;
        }
        i += 1;
    }
    Ok(assets)
}

/// Scan what `gh release create|upload` publishes of one asset argument, `<path>` or
/// `<path>#<label>`: the file's content, and its base name or the label. The directory part
/// is sent nowhere, so `personal-paths` does not apply to the argument's text while every
/// other rule does; the base name and the label are scanned in full on their own. The file
/// is read where `gh` reads it, against `--repo`. An ELF, Mach-O or PE executable is scanned
/// as `scan-artifact` scans it, a gzip-compressed tar or a zip archive member by member, any
/// other file as UTF-8 text; a file that is none of these is refused.
fn scan_asset(args: &Args, matchers: &scan::Matchers, i: usize, argument: &str) -> Result<()> {
    let n = i + 1;
    let mut broken = matchers.text(argument.as_bytes());
    broken.retain(|(_, rule)| *rule != "personal-paths");
    refuse_broken(&format!("argument {n}"), &broken)?;
    // `gh` splits at the first `#` after the first byte.
    let (file, label) = match argument.find('#') {
        Some(at) if at > 0 => (&argument[..at], Some(&argument[at + 1..])),
        _ => (argument, None),
    };
    let path = std::path::Path::new(file);
    let name = path
        .file_name()
        .map_or(file.as_bytes(), |name| name.as_encoded_bytes());
    refuse(matchers, &format!("argument {n}, the asset's name,"), name)?;
    if let Some(label) = label {
        refuse(
            matchers,
            &format!("argument {n}, the asset's label,"),
            label.as_bytes(),
        )?;
    }
    // `gh` uploads every file a pattern matches; the scan reads one file.
    ensure!(
        !file.contains(['*', '?', '[', '\\']),
        "argument {n} is a file pattern; name each file, so the scan reads what `gh` uploads"
    );
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        args.repo.join(path)
    };
    let what = format!("argument {n}, the asset it names");
    // Checked before the file is opened: opening a FIFO for reading waits for a writer. A
    // symbolic link is followed, as `gh` follows it.
    let metadata = fs::metadata(&resolved).map_err(|_| anyhow::anyhow!("{what}, unreadable"))?;
    ensure!(metadata.is_file(), "{what}, is not a regular file");
    let bytes = read_asset(&resolved, &what)?;
    let unpacked;
    let mut files = Files::default();
    if archive::is_gzip(&bytes) || zip::is_zip(&bytes) {
        unpacked = if archive::is_gzip(&bytes) {
            archive::unpack(&bytes, MAX_ASSET_BYTES)
        } else {
            zip::unpack(&bytes, MAX_ASSET_BYTES)
        }
        .map_err(|error| anyhow::anyhow!("{what}, {error}"))?;
        admit_archive(matchers, &what, &unpacked, &mut files)?;
    } else {
        files.admit(matchers, what, &bytes)?;
    }
    files.scan(args)
}

/// Admit the members of a gzip-compressed tar or a zip asset. Every name and every type is
/// judged before any content, so these refusals cost no scanner run: the gzip header's file
/// name and comment, the comments of a zip archive and each member's name are scanned with
/// every rule, and a member is a directory without data or a regular file inside the archive.
/// Each regular file is then admitted as an asset is.
fn admit_archive<'a>(
    matchers: &scan::Matchers,
    what: &str,
    archive: &'a archive::Archive,
    files: &mut Files<'a>,
) -> Result<()> {
    for (note, bytes) in &archive.notes {
        refuse(matchers, &format!("{what}, {note},"), bytes)?;
    }
    let mut named = Vec::with_capacity(archive.members.len());
    for (i, member) in archive.members.iter().enumerate() {
        let k = i + 1;
        ensure!(
            !member.name.is_empty(),
            "{what}, member {k}, has an empty name"
        );
        let name = std::str::from_utf8(&member.name).map_err(|_| {
            anyhow::anyhow!("{what}, member {k}, has a name that is not UTF-8 text")
        })?;
        refuse(
            matchers,
            &format!("{what}, the name of member {k},"),
            name.as_bytes(),
        )?;
        // Named only once the name broke no rule.
        let member_what = format!("{what}, member {k} `{name}`");
        ensure!(
            !member.escapes(),
            "{member_what}, is an absolute path or has a `..` component"
        );
        if member.is_directory() {
            ensure!(
                member.data.is_empty(),
                "{member_what}, is a directory that carries data"
            );
        } else {
            ensure!(
                member.is_file(),
                "{member_what}, is {}, not a regular file or a directory",
                member.kind_name()
            );
            named.push((member_what, &archive.data[member.data.clone()]));
        }
    }
    for (member_what, bytes) in named {
        files.admit(matchers, member_what, bytes)?;
    }
    Ok(())
}

/// The files of one asset that passed the private rules, waiting for the scanners: an asset,
/// or the regular files of an archive asset.
#[derive(Default)]
struct Files<'a> {
    executables: Vec<(String, &'a [u8])>,
    texts: Vec<(String, &'a [u8])>,
}

impl<'a> Files<'a> {
    /// An ELF, Mach-O or PE executable, known by its magic number, waits for the scan
    /// `scan-artifact` makes, which refuses what its parser cannot read; any other file must
    /// be UTF-8 text that breaks no private rule (a binary one, by `scan::is_binary`, read by
    /// its runs of text), and waits for the secret scanner.
    fn admit(&mut self, matchers: &scan::Matchers, what: String, bytes: &'a [u8]) -> Result<()> {
        if artifact::is_executable(bytes) {
            self.executables.push((what, bytes));
            return Ok(());
        }
        ensure!(
            std::str::from_utf8(bytes).is_ok(),
            "{what}, is neither an ELF, Mach-O or PE executable nor UTF-8 text, so it cannot be \
             scanned"
        );
        refuse_content(matchers, &format!("{what},"), bytes)?;
        self.texts.push((what, bytes));
        Ok(())
    }

    /// Each executable as `scan-artifact` scans it, then every text in one run of the same
    /// secret scanner that committed files go through.
    fn scan(self, args: &Args) -> Result<()> {
        let mut scanner = Gitleaks {
            binary: match &args.gitleaks {
                Some(path) => path.clone(),
                None => policy::root()?.join("bin/gitleaks"),
            },
        };
        if !self.executables.is_empty() {
            let policy = Policy::load(&policy_file(args.policy.as_deref())?)?;
            for (what, bytes) in &self.executables {
                artifact::validate_bytes(bytes, &policy, &mut scanner)
                    .map_err(|error| anyhow::anyhow!("{what}: {error}"))?;
            }
        }
        if self.texts.is_empty() {
            return Ok(());
        }
        let units: Vec<Unit> = self
            .texts
            .iter()
            .map(|(_, bytes)| Unit {
                location: "release:asset".into(),
                bytes: bytes.to_vec(),
                workflow: false,
                inherited: None,
            })
            .collect();
        if let Some(secret) = scanner.scan(&units)?.first() {
            let what = &self.texts[secret.unit].0;
            bail!("{what}, breaks secrets rule; private details remain local");
        }
        Ok(())
    }
}

/// The largest asset the scan reads, the bound `scan-artifact` reads an executable with.
const MAX_ASSET_BYTES: u64 = 128 * 1024 * 1024;

/// Read an asset, refusing it when it is larger than `MAX_ASSET_BYTES`.
fn read_asset(path: &std::path::Path, what: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let unreadable = || anyhow::anyhow!("{what}, unreadable");
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| unreadable())?
        .take(MAX_ASSET_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    ensure!(
        bytes.len() as u64 <= MAX_ASSET_BYTES,
        "{what}, is larger than {} MiB, the most the scan reads",
        MAX_ASSET_BYTES / (1024 * 1024)
    );
    Ok(bytes)
}

/// The trusted policy file: `--policy`, or `policy.json` under the configuration root.
fn policy_file(path: Option<&std::path::Path>) -> Result<PathBuf> {
    match path {
        Some(path) => Ok(path.to_path_buf()),
        None => Ok(policy::root()?.join("policy.json")),
    }
}

/// The private rules alone, for the verbs that publish rather than commit. A missing
/// policy is a refusal, never an unscanned send.
fn matchers(path: Option<&std::path::Path>) -> Result<scan::Matchers> {
    scan::Matchers::build(&Policy::load(&policy_file(path)?)?)
}

/// GitHub's own message for a refused `api` request, once the private-rule matchers
/// have read it. Without a trusted policy the refusal stays status only.
fn api_failure(error: anyhow::Error, policy: Option<&std::path::Path>) -> anyhow::Error {
    match error.downcast_ref::<delivery::ApiFailure>() {
        Some(failure) => anyhow::anyhow!(failure.render(matchers(policy).ok().as_ref())),
        None => error,
    }
}

/// Refuse without echoing the matched text, as every other scanner here does.
fn refuse(matchers: &scan::Matchers, what: &str, bytes: &[u8]) -> Result<()> {
    refuse_broken(what, &matchers.text(bytes))
}

/// As `refuse`, for a file published outside Git: a binary file is read by its runs of text
/// and refused with their byte offsets, any other file as text.
fn refuse_content(matchers: &scan::Matchers, what: &str, bytes: &[u8]) -> Result<()> {
    refuse_broken(what, &matchers.content(bytes))
}

/// Refuse when `broken`, the rules some text breaks with their lines or offsets, is not empty.
fn refuse_broken<P: Copy + Into<scan::Place>>(what: &str, broken: &[(P, &str)]) -> Result<()> {
    ensure!(
        broken.is_empty(),
        "{what} breaks {} private rule(s): {}; private details remain local",
        broken.len(),
        broken
            .iter()
            .take(6)
            .map(|(place, rule)| format!("{} {rule}", (*place).into()))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// The most wall time the test step may take; `.config/nextest.toml` holds the same bound as
/// `global-timeout`, and kills a single test at 60 s.
const TEST_STEP_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The gate's test step: refuse before any test runs when cargo-nextest or the pinned scanner
/// is missing, build the tests outside the bound, run them under cargo-nextest, print the ten
/// slowest tests from its JUnit report, and fail a run that took longer than the bound.
fn test_step(repo: &std::path::Path, scanner: &std::path::Path) -> Result<()> {
    let cargo = |args: &[&str]| {
        let mut command = std::process::Command::new("cargo");
        command
            .current_dir(repo)
            .args(args)
            .env("B10X_GATES_GITLEAKS", scanner);
        command
    };
    let nextest = cargo(&["nextest", "--version"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    ensure!(
        nextest.is_ok_and(|status| status.success()),
        "the test step needs cargo-nextest (the version .config/nextest.toml requires) on PATH: \
         `cargo install --locked cargo-nextest`; no test was run"
    );
    let version = std::process::Command::new(scanner)
        .arg("version")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output();
    ensure!(
        version.is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).trim() == b10x_gates::GITLEAKS_VERSION
        }),
        "the test step needs the pinned Gitleaks {} at {} (B10X_GATES_GITLEAKS); no test was run",
        b10x_gates::GITLEAKS_VERSION,
        scanner.display()
    );
    let built = cargo(&[
        "nextest",
        "run",
        "--locked",
        "--profile",
        "default",
        "--no-run",
    ])
    .status()?;
    ensure!(
        built.success(),
        "Gates correctness gate failed: the tests do not build"
    );
    let metadata = cargo(&["metadata", "--locked", "--format-version", "1", "--no-deps"])
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(metadata.status.success(), "cargo metadata failed");
    let target: PathBuf =
        serde_json::from_slice::<serde_json::Value>(&metadata.stdout)?["target_directory"]
            .as_str()
            .context("cargo metadata names no target directory")?
            .into();
    let report = target.join("nextest/default/junit.xml");
    match fs::remove_file(&report) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error)?,
        _ => {}
    }
    let start = std::time::Instant::now();
    let status = cargo(&["nextest", "run", "--locked", "--profile", "default"]).status()?;
    let elapsed = start.elapsed();
    let junit = fs::read_to_string(&report).ok();
    if let Some(junit) = &junit {
        println!("the ten slowest tests:");
        for (time, name) in slowest(junit, 10) {
            println!("{time:>9.3}s {name}");
        }
    }
    println!("test step: {:.1} s wall", elapsed.as_secs_f64());
    ensure!(status.success(), "Gates correctness gate failed: tests");
    ensure!(
        junit.is_some(),
        "the test step wrote no report at {}",
        report.display()
    );
    ensure!(
        elapsed <= TEST_STEP_LIMIT,
        "Gates correctness gate failed: the test step took {:.1} s, over its {} s budget",
        elapsed.as_secs_f64(),
        TEST_STEP_LIMIT.as_secs()
    );
    Ok(())
}

/// The `count` slowest test cases of a JUnit report, slowest first, as (seconds, name).
fn slowest(junit: &str, count: usize) -> Vec<(f64, String)> {
    let case = regex::Regex::new(r"<testcase\s[^>]*>").expect("static pattern");
    let attribute = |tag: &str, name: &str| {
        regex::Regex::new(&format!(r#"\s{name}="([^"]*)""#))
            .expect("static pattern")
            .captures(tag)
            .map(|v| v[1].to_owned())
    };
    let mut cases: Vec<(f64, String)> = case
        .find_iter(junit)
        .filter_map(|tag| {
            let tag = tag.as_str();
            let time = attribute(tag, "time")?.parse().ok()?;
            let name = attribute(tag, "name")?;
            Some(match attribute(tag, "classname") {
                Some(binary) => (time, format!("{binary} {name}")),
                None => (time, name),
            })
        })
        .collect();
    cases.sort_by(|a, b| b.0.total_cmp(&a.0));
    cases.truncate(count);
    cases
}

fn bootstrap(directory: &std::path::Path) -> Result<()> {
    let (platform, checksum) = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => (
            "linux_x64",
            "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        ),
        ("linux", "aarch64") => (
            "linux_arm64",
            "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
        ),
        ("macos", "x86_64") => (
            "darwin_x64",
            "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
        ),
        ("macos", "aarch64") => (
            "darwin_arm64",
            "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
        ),
        _ => anyhow::bail!(
            "bootstrap supports Linux and macOS; use the pinned upstream binary on other platforms"
        ),
    };
    let version = b10x_gates::GITLEAKS_VERSION;
    let url = format!(
        "https://github.com/gitleaks/gitleaks/releases/download/v{version}/gitleaks_{version}_{platform}.tar.gz"
    );
    let bytes = reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(std::time::Duration::from_secs(120))
        .build()?
        .get(url)
        .send()?
        .error_for_status()?
        .bytes()?;
    ensure!(
        b10x_gates::digest(&bytes) == checksum,
        "published scanner checksum mismatch"
    );
    fs::create_dir_all(directory)?;
    let temporary = tempfile::tempdir_in(directory)?;
    let archive = temporary.path().join("scanner.tar.gz");
    fs::write(&archive, bytes)?;
    let output = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(&archive)
        .arg("-C")
        .arg(temporary.path())
        .arg("gitleaks")
        .output()?;
    ensure!(output.status.success(), "scanner archive extraction failed");
    fs::rename(
        temporary.path().join("gitleaks"),
        directory.join("gitleaks"),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::slowest;

    /// The report nextest writes: one `testcase` per test, its seconds in `time`, the binary in
    /// `classname`; attributes in any order, cases in any order.
    #[test]
    fn the_slowest_cases_come_first_with_their_binary() {
        let junit = r#"<testsuites><testsuite name="b10x-gates::main" tests="3">
<testcase name="a::quick" classname="b10x-gates::main" timestamp="2026-11-29T00:00:00Z" time="0.010"></testcase>
<testcase time="12.500" name="b::slow" classname="b10x-gates::main"><failure type="test failure"/></testcase>
<testcase name="c::middle" classname="b10x-gates" time="3.25"/>
</testsuite></testsuites>"#;
        assert_eq!(
            slowest(junit, 2),
            vec![
                (12.5, "b10x-gates::main b::slow".to_owned()),
                (3.25, "b10x-gates c::middle".to_owned()),
            ]
        );
        assert_eq!(slowest(junit, 10).len(), 3);
        assert!(slowest("<testsuites/>", 10).is_empty());
    }
}
