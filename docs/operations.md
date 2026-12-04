# Operations

Day-2 operations, state management, and troubleshooting.

## Deploying Changes

```bash
cd stacks
terragrunt run --all -- plan     # Preview
terragrunt run --all -- apply    # Apply

# Single module
cd stacks/management/security
terragrunt plan && terragrunt apply
```

Run these from the checkout's real path, never through a symlinked directory. Through a symlink Terragrunt sees no dependency edges and runs every unit at once (the unit list it prints has no nesting). The reason and the errors it produces are in [Getting Started](getting-started.md#1-clone-and-configure).

Before the plan, run `make config-check` from the repository root. It reads `env/common.hcl` and `env/accounts.hcl` offline and names every key that neither the matching `*.example` file nor any unit under `stacks/` or `configurations/` reads. The closest known key is the hint: `env/common.hcl:85: unrecognized key enable_loging (did you mean enable_logging?)`. Every optional key is read with a default, so a misspelt key would otherwise plan the default without a word. A file whose keys are all known prints no line below the heading. The check only warns. `CONFIG_CHECK=strict make config-check` fails on a finding.

Before the FIRST org-wide apply against accounts that an earlier deployment already populated, import what already lives there: [Importing the Existing Deployment](import-existing-deployment.md) (46 objects, one-time, by hand).

## Enabling/Disabling Modules

Toggle in `env/common.hcl`, then apply. Disabled modules are skipped. Units that read a disabled module's outputs are skipped only in the cases named below.

### Switching a module off

A switched-off module is skipped by every `run --all` command, `destroy` included: its resources stay in AWS and are no longer managed. Two kinds of units that read its outputs are skipped with it: the config recorders while `enable_logging` is false, and `audit/security-org-config` while `enable_security` is false. The other units that read `management/logging` are not skipped: `management/networking`, `management/security`, `management/monitoring`, `management/config-rules`, `management/config-recorder-members`, `workload-dev/networking` and `audit/security-org-config`. With `enable_logging = false` and no applied logging unit, their apply stops with "detected no outputs". To remove the resources, destroy each unit directly while its toggle is still on, dependents first, then set the toggle to false:

```bash
(cd stacks/audit/security-org-config && terragrunt destroy)
(cd stacks/management/security && terragrunt destroy)
```

A direct `terragrunt destroy` in a unit also works after the toggle is off. For an account of an `ou_deployments` entry, remove the account from the entry and apply once before deleting the entry.

### Switching Audit Manager off

On a deployment that had `enable_audit_manager = true`, apply `stacks/management/security` on its own after setting the toggle to false, then run the organization-wide apply:

```bash
(cd stacks/management/security && terragrunt apply)   # deregisters the Audit Manager delegated administrator
(cd stacks && terragrunt run --all -- apply)
```

The security unit holds the delegated administrator registration (`aws_organizations_delegated_administrator.audit_manager`). The organization unit drops the service principal `auditmanager.<dns suffix>` with the toggle and runs before the security unit. An organization-wide run alone therefore fails in the organization unit until the security unit has removed the delegate: `ConstraintViolationException: You have delegated administrator/s for this service. De-register them in order to disable service access.`

## Adding Accounts

Add to `accounts` list in `env/common.hcl`. Apply the accounts stack. Account IDs propagate via dependency outputs. Create a config-recorder stack for the new account.

## Account Warming and Onboarding

TLZ supports a warm/promote pattern for account onboarding, using Terragrunt per-account stacks for baseline provisioning.

### Warm Account Lifecycle

![Account lifecycle: an account added with warm = true is Warm, setting warm = false and running the pipeline promotes it, and it is Active when the pipeline completes](diagrams/img/account-lifecycle.png)

1. **Create warm account** — Add to `env/common.hcl` with `warm = true`:
   ```hcl
   {
     name                     = "NewWorkload"
     email                    = "admin+newworkload@example.com"
     organizational_unit_name = "Workloads/Prod"
     warm                     = true
     tags                     = { AccountType = "Workload" }
   }
   ```
   Run `terragrunt run --all -- apply` on the accounts stack. The account is created in AWS Organizations but skips security/networking configuration.

2. **Promote warm account** — Set `warm = false` on the account entry, then run the full Terragrunt pipeline:
   ```bash
   cd stacks
   terragrunt run --all -- apply
   ```
   This provisions: Config Recorder, GuardDuty enrollment, SecurityHub enrollment, IAM baseline roles, networking (VPC, TGW attachment), and monitoring.

3. **Identify warm accounts** — The `warm_account_ids` output from the accounts module lists all accounts awaiting promotion. Use this in downstream automation:
   ```bash
   cd stacks/management/accounts
   terragrunt output warm_account_ids
   ```

## Suspending an Account

The example configuration declares a `Suspended` OU with `ignore = true` and attaches the deny-all `suspended-guardrails` policy to it. An account declared in that OU (or in an OU below it) is **suspended**: it stays declared and managed by the accounts unit and keeps its ID in `account_ids`, but it leaves `active_account_ids` and `active_account_ou_ids`, joins no `ou_deployments` membership, and its per-account units (`stacks/<account>/*`) resolve no account ID and are skipped. No unit assumes a role in the account, which the deny-all policy would refuse anyway. The accounts unit names every suspended account on each plan (`suspended_account_names`).

The policy denies every action inside the account, including the destroy of the resources the landing zone put there. Remove them **before** the move:

1. **While the account is still in its working OU**, destroy what the organization-wide units hold in it, then its per-account units (`<id>` is the 12-digit account ID):
   ```bash
   (cd stacks/management/member-roles && terragrunt destroy -target='module.acct_<id>')
   (cd stacks/management/config-recorder-members && terragrunt destroy \
     -target='aws_config_configuration_recorder_status.acct_<id>' \
     -target='aws_config_delivery_channel.acct_<id>' \
     -target='aws_config_configuration_recorder.acct_<id>')
   # each ou-deployment unit whose entry resolves the account:
   (cd stacks/management/ou-deployment/ssm-parameters && terragrunt destroy -target='module.ssm_parameters_<id>')
   (cd stacks/management/ou-deployment/service-quotas && terragrunt destroy -target='module.service_quotas_<id>')
   (cd stacks/management/ou-deployment/backup-vaults && terragrunt destroy -target='module.backup_<id>')
   (cd stacks/management/ou-deployment/event-bus-policy && terragrunt destroy -target='aws_cloudwatch_event_bus_policy.acct_<id>')
   # the account's own units, for example:
   (cd stacks/workload-dev/workload-compute && terragrunt destroy)
   (cd stacks/workload-dev/config-recorder && terragrunt destroy)
   ```
2. **Move the account** — set `organizational_unit_name = "Suspended"` on its entry in `env/common.hcl` and apply the accounts unit. The move is in place (`MoveAccount`); the deny-all policy applies at once:
   ```bash
   (cd stacks/management/accounts && terragrunt apply)
   ```
3. **Check** — `cd stacks && terragrunt run --all -- plan` shows the account in no unit any more. Units that read the accounts unit's outputs (security, config rules, IAM, networking shares, backup, customizations) drop the account from their inputs and update in place.
4. **Close the account** later, as described under [Destroy](getting-started.md#destroy) in the getting-started guide.

If step 1 was skipped, every unit that generated a provider for the account (member-roles, config-recorder-members, the ou-deployment units) fails with Terraform's `Provider configuration not present ... has been removed` for the account's resources. Remove them from the state; they stay in the suspended account, unreachable, and go with its closure:

```bash
(cd stacks/management/member-roles && terragrunt state rm 'module.acct_<id>')
```

To bring an account back, declare it in a working OU again and apply the accounts unit; the next organization-wide apply configures it like a new account.

## Pipeline Mode Bootstrap

The pipeline runs the stacks as an operator does: its build writes a profile of the configured `aws_profile` name into the container before Terragrunt starts, and that profile assumes `TLZDeploymentRole` in the management account with the container's own role. The repository the pipeline builds carries `env/common.hcl` and `env/accounts.hcl` with every account id, so no account lookup runs in the container. The order of the first apply — deployment account, deployment bootstrap, organization-wide apply, then the pipeline — is in [Getting Started — Deployment account mode](getting-started.md#deployment-account-mode); the identities and hops are in [Architecture — Credential chain](architecture.md#credential-chain). After the first successful pipeline run, local execution is only for bootstrap and emergencies.

## State Management

Each module has its own S3 state. Use `terragrunt state list` in any stack directory. Force-unlock with `terraform force-unlock <LOCK_ID>` if needed.

### Local backend (`state_backend = "local"`)

With `state_backend = "local"`, state lives **outside the repository** at
`$TLZ_STATE_DIR/<unit>/terraform.tfstate` — `$HOME/.tlz-state/<unit>/terraform.tfstate`
when `TLZ_STATE_DIR` is unset — keyed per unit exactly like the S3 key
(e.g. `management/security`). The path is set in `stacks/root.hcl` and
repeated verbatim in the two bootstrap units (they do not include root).
Three rules:

- **Absolute.** Terraform's local backend resolves a relative path against
  its working directory, which under Terragrunt is the `.terragrunt-cache`
  generation; any `env/*.hcl` edit re-hashes the unit and orphans the state.
  A parse-time guard aborts on a relative `TLZ_STATE_DIR` (or unset `HOME`).
- **Outside the repo.** A gitignored directory inside the repository, such
  as `<repo>/.state/`, is exactly what `git clean -xfd` deletes. Live state
  must never sit where a routine git command removes it.
- **One directory per deployment.** The default is shared per user. If one
  machine hosts several TLZ deployments, set `TLZ_STATE_DIR` per clone
  (shell profile or direnv) — otherwise both deployments read and write the
  *same* per-unit state files. This is enforced: the first
  plan, apply or render in a state directory writes `<state_dir>/.tlz-clone`
  carrying the clone's absolute repository path, and a run from a *different*
  clone is refused before any backend is initialised, with a message that
  names both clones and both ways out — `export TLZ_STATE_DIR=<dir>` for the
  second clone, or remove `<state_dir>/.tlz-clone` if the clone it names is
  gone for good. Removing the marker does not remove the per-unit state
  files already in that directory: they stay, and belong to whichever clone
  runs next — move them out first if the old deployment's state is to be
  kept. A clone that is moved or renamed is refused by its own marker too,
  since its repository path has changed; the same remedy (remove the marker)
  applies. A single clone never notices the marker; `state_backend =
  "s3"` writes none. If you choose a custom `TLZ_STATE_DIR`, it
  must be set in **every** session: a session without it silently falls back
  to `~/.tlz-state`, sees empty state, and plans to re-create the world.

### Migrating local state out of the repository

For a deployment whose state sits at the old interim path
`<repo>/.state/<unit>/terraform.tfstate`. The per-unit keying is identical on
both sides, so the move is a tree copy — but the verification is not
optional: one unit's state in the reference deployment had to be
hand-reconciled from two split cache generations, and a wrong step here
silently overwrites exactly that kind of file.

**Never use `terraform init -migrate-state` and never `-force-copy`.** Both
copy the backend-*recorded* old state over the destination file. If the old
record points at a stale or split state (the exact situation the hand-
reconciled unit was rescued from), the reconciled file is destroyed. If any
init ever asks *"Do you want to copy existing state to the new backend?"* —
answer **no** and treat it as a failed precondition: a stale backend record
survived step 4.

1. **Stop.** No `terraform`/`terragrunt` command may run against this
   deployment until step 6 has passed for every unit.
2. **Choose the destination.** Default: `~/.tlz-state` (recommended for a
   single deployment). Custom: `export TLZ_STATE_DIR=/abs/path` — absolute,
   outside the repository, persisted in your shell profile.
3. **Back up, then copy.** From the repo root:
   ```bash
   tar -czf ~/tlz-state-backup-$(date +%Y%m%d-%H%M%S).tar.gz .state
   mkdir -p ~/.tlz-state          # or "$TLZ_STATE_DIR"
   cp -a .state/. ~/.tlz-state/
   diff -r .state ~/.tlz-state    # must print nothing
   ```
4. **Remove the stale backend records.** Each deployed unit's
   `.terragrunt-cache` holds a backend record pointing at the old path; left
   in place, the next init offers the state-copy prompt from the warning
   above. The cache holds **no live state** (state moved out of it in the
   previous migration), so it is safe to delete wholesale:
   ```bash
   find stacks -type d -name .terragrunt-cache -prune -exec rm -rf {} +
   ```
   Do **not** use `git clean -xfd` for this while `<repo>/.state` still
   exists — it would delete that too.
5. **Record the pre-move instance counts** from the copied files (one line
   per resource instance, the same thing `terragrunt state list` counts):
   ```bash
   for f in $(find ~/.tlz-state -name terraform.tfstate | sort); do
     echo "$f: $(jq '[.resources[].instances | length] | add' "$f")"
   done
   ```
6. **Verify every unit through Terragrunt** (this re-inits against the new
   path — watch for the forbidden copy prompt):
   ```bash
   cd stacks/<unit> && terragrunt state list | wc -l
   ```
   The count must equal step 5's number for that unit. The table shows a
   reference deployment (all under `stacks/management/`). These are resource
   **instances** — what `terragrunt state list` and step 5's `jq` both count —
   NOT the number of `resources` entries in the state file, which differs in
   both directions: a `count = 0` resource keeps an entry with zero instances,
   while a `for_each` resource is one entry with many. Comparing the wrong
   metric makes a healthy migration look broken.

   | Unit | Instances |
   |---|---|
   | organization | 53 |
   | accounts | 12 |
   | logging | 40 |
   | monitoring | 35 |
   | backup | 5 |
   | config-rules | 38 |
   | budgets | 1 |
   | security | 78 |

   A unit listing **0 resources** means the wrong path is being read — check
   `TLZ_STATE_DIR`, check the copy — **stop; do not plan or apply.**
7. **Plan-check one small unit read-only** (e.g. budgets, 1 instance):
   `terragrunt plan` must not want to *create* resources that exist live —
   a create-the-world plan means empty or wrong state, even if step 6 looked
   plausible.
8. **Only after all units pass 6 and 7**, retire the old tree — move it
   aside first, delete later:
   ```bash
   mv .state .state.migrated-$(date +%Y%m%d)
   ```
   (S3-mode deployments: the same copy already covered the bootstrap units'
   local state at `.state/management/bootstrap/` and
   `.state/deployment/bootstrap/`, since the keying is identical.)

**Deployments whose state still sits inside `.terragrunt-cache`** (never
migrated to the interim `.state/` scheme): follow the procedure in the
comment above `remote_state` in `stacks/root.hcl` — select the authoritative
file per unit **by content, never by mtime** (non-empty `resources`, then
highest `serial` within one `lineage`; the orphaning bug means the newest
generation often holds the *empty* state), and copy it directly to
`$TLZ_STATE_DIR/<unit>/terraform.tfstate` (default `~/.tlz-state/...`). Then
verify with steps 6–7 above.

### Switching the backend from local to S3

Turning `state_backend = "local"` into `"s3"` in `env/common.hcl` is a single
edit that moves **every** unit at once: all 29 units that include
`stacks/root.hcl` re-key their backend on the next init. Two units are exempt
by construction — `stacks/management/bootstrap` and
`stacks/deployment/bootstrap` pin `backend = "local"` in their own
`terragrunt.hcl`, so their state stays local and is never uploaded.

Preconditions:

- **The bucket and the lock table must exist, and the state must already be
  in the bucket.** `stacks/management/bootstrap` creates both from
  `state_bucket_name` and `lock_table_name`. Flipping the switch against an
  **empty** bucket is the trap: every unit then reads 0 resources, and the
  next plan wants to create everything that is already live.
- **Keying is identical on both sides.** Local
  `$TLZ_STATE_DIR/<unit>/terraform.tfstate` versus S3 key
  `<unit>/terraform.tfstate` — the move is a per-file upload, nothing is
  renamed.
- **From the flip onwards every operation takes a DynamoDB lock.** The table
  must be `ACTIVE`; a killed run leaves a stale lock, cleared per unit with
  `terragrunt force-unlock <lock-id>`.

**Never use `terraform init -migrate-state` and never `-force-copy`** — same
reason as the section above. Upload the files first, then init with
`-reconfigure`, which drops the stale backend record instead of copying from
it.

1. **Stop.** No `terraform`/`terragrunt` command against this deployment
   until step 6 has passed for every unit that holds state.
2. **Record the pre-move instance counts** from the local files:
   ```bash
   S=${TLZ_STATE_DIR:-$HOME/.tlz-state}
   for f in $(find "$S" -name terraform.tfstate | sort); do
     echo "$f: $(jq '[.resources[].instances | length] | add // 0' "$f")"
   done
   ```
3. **Upload each unit's state to its key.** Derive the list from the state
   directory instead of typing it — a hard-coded list silently skips a unit
   that gained local state after this section was written. The two bootstrap
   units are excluded because each pins `backend = "local"` in its own
   `terragrunt.hcl`, so their state never moves to S3 and `$TLZ_STATE_DIR`
   must not be deleted afterwards.
   ```bash
   B=$(grep -oP 'state_bucket_name\s*=\s*"\K[^"]+' env/common.hcl)
   UNITS=$(cd "$S" && find . -name terraform.tfstate \
     | sed 's|^\./||; s|/terraform\.tfstate$||' \
     | grep -vxE 'management/bootstrap|deployment/bootstrap' | sort)
   echo "$UNITS"   # read the list before uploading anything
   for u in $UNITS; do
     aws s3 cp "$S/$u/terraform.tfstate" "s3://$B/$u/terraform.tfstate"
   done
   ```
4. **Verify every upload by checksum — equal size is not proof.** For a
   single-part upload the ETag is the MD5 of the object. This must be its own
   loop over `$UNITS`: after step 3 the bare variable `$u` still holds only
   the *last* unit, so a single `head-object` call verifies one file while
   reading as though it verified all of them.
   ```bash
   for u in $UNITS; do
     E=$(aws s3api head-object --bucket "$B" --key "$u/terraform.tfstate" \
       --query ETag --output text | tr -d '"')
     M=$(md5sum "$S/$u/terraform.tfstate" | cut -d' ' -f1)
     [ "$E" = "$M" ] && echo "OK       $u" || echo "MISMATCH $u $E $M"
   done
   ```
   Every line must read `OK`, and there must be one line per unit in
   `$UNITS`. A `MISMATCH` means a truncated or half-written object — **stop.**
5. **Flip the switch:** `state_backend = "s3"` in `env/common.hcl`. Back that
   file up first — it is gitignored, so a wrong edit cannot be recovered from
   git.
6. **Verify every unit through Terragrunt:**
   ```bash
   cd stacks/<unit> && terragrunt init -reconfigure && terragrunt state list | wc -l
   ```
   The count must equal step 2's number for that unit. If an init asks *"Do
   you want to copy existing state to the new backend?"* — answer **no**,
   delete that unit's `.terragrunt-cache`, and re-init. A unit listing **0**
   means the wrong key or the wrong bucket — **stop; do not plan or apply.**
7. **Plan-check one unit that holds state:** `terragrunt plan` must print
   `0 to add` and `0 to destroy`. A create-the-world plan means the backend
   is reading an empty key, even if step 6 looked plausible.
8. **Do not delete `$TLZ_STATE_DIR`** — the two bootstrap units keep reading
   their state from it. Once a migrated unit has passed 6 and 7, move only
   that unit's directory aside:
   `mv "$S/<unit>" "$S/<unit>.pre-s3-$(date +%Y%m%d)"`.

On a reference deployment (`management/organization`):
`aws_profile = ""` is passed through unguarded and lands verbatim as
`profile = ""` in the generated `backend.tf` — init accepts it (the two
provider blocks map an empty profile to `null`, `remote_state` does not).
The unit listed 53 instances before and 53 after, and its plan printed
`Plan: 0 to add, 1 to change, 0 to destroy`: a pre-existing no-op diff on one
policy (a single-element list read back as a string), not caused by the move.

## Destroy

```bash
# Local backend (run --all skips both bootstrap units in this mode)
(cd stacks && terragrunt run --all -- destroy)

# S3 backend: the bootstrap unit holds the state bucket and lock table of
# every other unit, so exclude it and destroy it last. Which unit that is
# follows enable_deployment_account; the other one refuses a direct call.

# enable_deployment_account = false
(cd stacks && terragrunt run --all --filter '!./management/bootstrap' -- destroy)
(cd stacks/management/bootstrap && terragrunt destroy)

# enable_deployment_account = true
(cd stacks && terragrunt run --all --filter '!./deployment/bootstrap' -- destroy)
(cd stacks/deployment/bootstrap && terragrunt destroy)
```

See [Getting Started — Destroy](getting-started.md#destroy) for the order and
the versioned state bucket.

Accounts with `close_on_deletion = false` (default) are removed from state but not closed in AWS.

With `enable_s3_object_lock` and COMPLIANCE retention, the `guardduty/` marker
object in the central log bucket cannot be deleted until its retention lapses,
so a destroy of the logging unit fails on it even with `force_destroy`. Known
and accepted — wait out the retention or exclude the bucket from the destroy.

## Adding Organizational Units

1. Edit `env/common.hcl` — add the new OU to `organizational_units`:

   ```hcl
   organizational_units = [
     # ... existing OUs ...
     { name = "NewOU", parent_name = "Workloads" },
   ]
   ```

   Use `parent_name = "__root__"` for top-level OUs. Nesting up to 5 levels is supported.

2. Apply the organization stack:

   ```bash
   cd stacks/management/organization
   terragrunt apply
   ```

3. If the new OU needs SCPs, add it to the `targets` list of the relevant SCP in `env/common.hcl` or `configurations/base/base.tfvars`, then re-apply the organization stack.

4. The new OU ID is available in the `ou_name_to_id` output for use by other stacks.

## Managing SCPs

### Adding or modifying an SCP

1. Create or edit the policy JSON in `configurations/policies/organization/`. Organization policies follow the naming convention `tlz-<name>.json`. The subdirectory matters: the loader reads policies per area, so a file placed directly under `configurations/policies/` is never picked up.

2. Add the SCP definition to `service_control_policies` in `env/common.hcl` (for org-level policies) or `configurations/base/base.tfvars` (for baseline guardrails):

   ```hcl
   {
     name        = "my-new-guardrail"
     description = "Description of what this SCP protects."
     content     = "__LOADER_INJECT__"   # loader reads from policies/ by name
     targets     = ["Workloads"]
   }
   ```

3. Apply the organization stack:

   ```bash
   cd stacks/management/organization
   terragrunt apply
   ```

AWS enforces a hard quota of 10 SCPs directly attached per root, OU or account (AWS raised it from 5; it cannot be increased by request). Check current attachment counts before adding new policies. Use `aws organizations list-policies-for-target` to verify.

### RCPs and declarative policies

Same workflow — edit `resource_control_policies` or `declarative_policies` in `env/common.hcl`, add the JSON file to `configurations/policies/organization/` using the same `tlz-<name>.json` convention, and apply the organization stack.

## Managing Config Rules

### Adding a new Config Rule

1. Add the rule to `managed_rules` in `configurations/base/managed-rules.json` (the list lives in JSON because `read_tfvars_file` cannot parse nested object structures):

   ```hcl
   {
     name              = "base-my-new-rule"
     source_identifier = "MY_AWS_MANAGED_RULE_IDENTIFIER"
     input_parameters  = {}
     excluded_accounts = []
     deployment_targets = []
     tags              = { ManagedBy = "TLZ" }
   }
   ```

2. Apply the config-rules stack:

   ```bash
   cd stacks/management/config-rules
   terragrunt apply
   ```

### Adding auto-remediation

1. Create an SSM Automation document in `configurations/ssm-documents/`. JSON and YAML are both accepted — the two remediation documents shipped with TLZ are JSON, `resource-policy-enforcement.yaml` is YAML.

2. Register the document in `ssm_documents` in `env/common.hcl`, pointing `content_file` at the file you created.

3. Add a remediation config to `remediation_configs` in `configurations/base/remediation-configs.json`:

   ```hcl
   {
     rule_name   = "base-my-new-rule"
     target_id   = "tlz-my-remediation-doc"
     target_type = "SSM_DOCUMENT"
     parameters  = { ... }
     automatic   = true
     maximum_automatic_attempts = 5
     retry_attempt_seconds      = 60
   }
   ```

4. Apply the config-rules stack.

## Log Analysis

### Central log bucket structure

All logs are stored in the central S3 bucket. The bucket is created by `stacks/management/logging` in the **management account** (the stack has no cross-account provider); its name carries the Log-Archive account ID (`tlz-central-logs-<log_archive_account_id>-<region>`), but the bucket does not live in that account:

| Prefix | Content | Source |
|---|---|---|
| `cloudtrail/` | Organization CloudTrail events (management + data events) | CloudTrail org trail |
| `config/` | AWS Config snapshots and history | Config Delivery Channel |
| `cloudwatch-logs/` | CloudWatch logs replicated via Kinesis/Firehose | CloudWatch Log subscriptions |
| `s3-access-logs/` | Not written. With `enable_separate_access_logs_bucket = true` the S3 server access logs of the central bucket go to this prefix in the separate access logs bucket; otherwise object access to the central bucket is recorded by the S3 data events of the organization trail (`cloudtrail_s3_data_events`, on by default) | S3 access logging |
| `guardduty/` | GuardDuty findings export | GuardDuty S3 publishing |
| `cur/` | Cost and Usage Reports | AWS CUR |
| `vpc-flow-logs/` | VPC and Transit Gateway flow logs of every account of the organization, each under its own `AWSLogs/<account>/` prefix. The bucket policy and the log bucket key admit the delivery from any member account (`aws:SourceOrgID`, `aws:SourceArn` of the region's logs service); `aws ec2 describe-flow-logs` shows the delivery state per flow log (`DeliverLogsStatus`, `DeliverLogsErrorMessage`) | VPC Flow Logs (`delivery.logs`) |
| `elb-logs/` | ELB access logs (separate bucket) | ELB access logging |

Only three prefixes have S3 lifecycle rules: `cloudtrail/`, `config/` and
`s3-access-logs/`, from `s3_lifecycle_rules` in `base.tfvars` — transition to
GLACIER_IR at 365 days, expiration at 1000 days (1095 or 2555 days under some
frameworks). The other prefixes of the bucket — `cloudwatch-logs/`,
`guardduty/`, `macie/`, `cur/` and the VPC flow logs under `vpc-flow-logs/` —
get no rule and are kept without limit. A rule for them goes into
`central_log_bucket_lifecycle_rules` in `env/common.hcl`. That input is the
whole rule set of the bucket, so it has to restate the three rules above too.
Only with `s3_lifecycle_rules` unset does the single `log_retention_days` rule
cover the whole bucket.

![Log flow: CloudTrail, AWS Config, GuardDuty and the Cost and Usage Report write to their prefixes in the central log bucket of the management account, CloudWatch log groups reach it through Kinesis Data Streams and Data Firehose, and ELB access logs go to their own bucket](diagrams/img/log-flow.png)

### Querying with Athena

Create an Athena table over the CloudTrail prefix using the standard CloudTrail SerDe. Partition by `region`, `year`, `month`, `day` for cost-effective queries.

### CloudWatch Logs Insights for SecurityHub findings

SecurityHub findings are forwarded to CloudWatch via EventBridge (log group `/aws/securityhub/findings`). Query with Logs Insights:

```
fields @timestamp, detail.findings.0.Title, detail.findings.0.Severity.Label
| filter detail.findings.0.Severity.Label = "CRITICAL"
| sort @timestamp desc
| limit 50
```

### CloudTrail log filters

TLZ ships one CloudWatch Log subscription filter, `org-trail-to-s3`: a catch-all
on the `/aws/cloudtrail/tlz-org-trail` log group that routes through a Kinesis
Data Stream and Firehose to the `cloudwatch-logs/` prefix of the central bucket.
Filters are defined in `cloudwatch_log_subscriptions` in `env/common.hcl` —
the entry must name a log group a module actually declares (an offline
test pins this), and the Kinesis chain is created as soon as the list is
non-empty.

### GuardDuty findings export

`modules/logging` creates a zero-byte `guardduty/` marker object in the central
bucket **before** the publishing destination can exist: S3 has no folders, but
`CreatePublishingDestination` validates the "folder" named by the destination
ARN and answers 400 on a fresh bucket without the marker. The ordering is
enforced in the module (`depends_on`), and the marker key derives from the same
local as the bucket's PutObject grant, so marker, grant and destination cannot
drift apart.

Two operational consequences:

- **Re-applying the logging unit narrows the live bucket grant** from the
  workaround's `<bucket>/*` back to `<bucket>/guardduty/*` — an in-place policy
  change, expected and correct.
- **Findings a workaround writes to the bucket root never expire on their
  own**: they fall outside every `guardduty/`-prefixed lifecycle rule. Check
  before acting — in a reference deployment the root
  held a single zero-byte `AWSLogs/` marker and no findings at all, because the
  widened grant existed only briefly; `aws s3api list-objects-v2 --bucket
  <bucket> --prefix AWSLogs/ --query '[length(Contents), sum(Contents[].Size)]'`
  answers it in one call. The non-destructive cleanup, when there IS something
  to clean, is the logging module's
  `guardduty_root_export_cleanup` variable — it builds one expiration rule
  per detector account under `AWSLogs/<account-id>/GuardDuty/` (the
  `/GuardDuty/` segment is pinned in the prefix, so account-trail keys under
  `AWSLogs/<account>/CloudTrail/...` cannot match), expires noncurrent
  versions too, and counts from object creation, so a `retention_days` below
  the objects' age removes them at the next lifecycle evaluation. Remove the
  variable once the root objects are gone; whether and when to expire the
  findings stays the operator's decision — the variable defaults to `null`
  and no rule exists without it.

Splitting the stream by service is an opt-in extension, not a default: each
additional filter adds Kinesis and Firehose throughput cost. Add one entry per
service you want partitioned separately, for example

```hcl
cloudwatch_log_subscriptions = [
  {
    name           = "org-trail-s3"
    log_group_name = "/aws/cloudtrail/tlz-org-trail"
    filter_pattern = "{ $.eventSource = \"s3.amazonaws.com\" }"
  },
  {
    name           = "org-trail-to-s3"
    log_group_name = "/aws/cloudtrail/tlz-org-trail"
    filter_pattern = ""
  },
]
```

## Managing EC2 Instances

### Session Manager

Session Manager is pre-configured — no SSH keys or bastion hosts needed.

| Setting | Value | Source |
|---|---|---|
| Session logging | CloudWatch Logs | `enable_session_manager_logging = true` |
| S3 logging | Disabled by default | `enable_session_manager_s3_logging = false` |
| Log group | `/aws/ssm/session-manager` | `session_manager_cloudwatch_log_group` |

The log group and the S3 bucket are **not created by the landing zone** — the
SSM Document API accepts any name, so a target that does not exist applies
cleanly and fails only when a session is opened (`Failed to upload session
logs`, or the session is refused where logging is enforced). Create both before
enabling session logging. The security module looks both names up at plan time
and warns when one does not exist in the account; see
[Session Manager Log Targets](../modules/security/README.md#session-manager-log-targets)
for the cross-account bucket caveat and the permissions the plan role needs.

### Instance profile requirement

All EC2 instances should have an instance profile. The `EC2-Default-SSM-Role` comes with an instance profile of the same name (the iam module names a profile after its role). The iam stack creates both in the management account; `stacks/management/member-roles` (toggle `enable_member_roles`) creates them, with `SSM-S3-Policy` and `End-User-Policy`, in every active account of the OUs its `deployment_targets` name (Security, Infrastructure, Workloads; see [member-roles module](../modules/member-roles/README.md)). The role provides:

- SSM Managed Instance Core (Session Manager, Run Command, Patch Manager)
- CloudWatch Agent
- S3 access for SSM operations (`SSM-S3-Policy`)
- Permission boundary: `End-User-Policy`

The Config Rule `base-ec2-instance-profile-attached` detects instances without a profile. Its automatic remediation is opt-in: it attaches the instance profile named in `remediation_instance_profile_name` in `env/common.hcl`, which ships as `""`. While that value is empty, the config-rules stack leaves the remediation out and nothing is attached. Set it to `EC2-Default-SSM-Role` to use the shipped profile; the profile has to exist in the account of the non-compliant instance.

### SSM Inventory

SSM Inventory collection runs every 12 hours across all managed instances, configured via `ssm_associations` in `env/common.hcl`:

```hcl
ssm_associations = [
  {
    name                = "AWS-GatherSoftwareInventory"
    schedule_expression = "rate(12 hours)"
    targets = [{ key = "InstanceIds", values = ["*"] }]
  },
]
```

## Migrating to the tlz Name Prefix

The resource name prefix changes from `lzt-` to `tlz-` (and IAM roles from `LZT*` to `TLZ*`). For every resource whose name attribute changes, Terraform plans a **destroy/create replacement** — `moved` blocks only cover state address moves, not name attribute changes. Expect replacements in these resource classes:

- Config recorder and delivery channel (per member account)
- SNS topics (alerting and severity routing)
- Lambda functions, their IAM roles, and SQS queues
- EventBridge rules
- The account-warming SSM Automation document
- Break-glass IAM users
- The deployment role (`LZTDeploymentRole` → `TLZDeploymentRole`)

Operational consequences to plan for:

- **Recording gap** — while the Config recorder and delivery channel are replaced, configuration changes are not recorded. Keep the window short and avoid unrelated changes during the apply.
- **SNS re-confirmation** — replaced topics lose their subscriptions; e-mail endpoints must confirm the subscription again before alerts flow.
- **New break-glass credentials** — replaced break-glass users receive new credentials. Distribute and store them anew, and revoke any material issued for the old users.

Run the rename apply with credentials that do **not** assume the deployment role being renamed: the role is destroyed and recreated during the apply and cannot carry the session that replaces it. Use management account credentials (or another administrative role) for this apply, then switch back.

## Migrating Security Hub Standards Subscriptions

The Security Hub standards subscriptions in `modules/security` and `modules/security-org-config` switched from `count` to `for_each` keyed by the standard's ARN suffix. The bundled `moved` blocks map the count indices of the **default delivery order** — all four standards enabled, sorted lexicographically: `[0]` FSBP, `[1]` CIS v1.4.0, `[2]` CIS v3.0.0, `[3]` NIST 800-53 v5.0.0.

Deployments whose enabled-standard list orders differently must run `terraform state mv` **before** the first apply of the new version — otherwise the mismapped subscriptions are destroyed and recreated, which in the delegated-admin module opens an org-wide findings-coverage gap for the affected standard. Example for `compliance_frameworks = ["nist-800-53"]` (three standards, NIST at index 2 where the moved block expects CIS v3.0.0):

```bash
terraform state mv \
  'aws_securityhub_standards_subscription.this[2]' \
  'aws_securityhub_standards_subscription.this["nist-800-53/v/5.0.0"]'
```

To derive the mapping for any configuration: list the enabled standards, sort their ARN suffixes lexicographically, and map each old index to its suffix. `terraform plan` verifies the result — a correct migration shows no destroy/create of a standards subscription.

## Moving the finding consumers to the Audit account

The GuardDuty findings export, the Macie classification export, the Security Hub finding aggregator and the automation rules reach the member accounts' findings only in the delegated administrator, the Audit account. With `security_finding_consumers_in_audit` (`env/common.hcl`, default true when the key is absent) and an Audit account, the next `terragrunt run --all -- apply` moves them there:

- `management/logging`: in-place updates of the central bucket policy (the GuardDuty and Macie grants gain the Audit account) and of the bucket key policy (the Macie statement). No replacement.
- `management/security`: destroys `aws_guardduty_publishing_destination.this[0]`, `time_sleep.guardduty_export_wait[0]`, `aws_securityhub_finding_aggregator.this[0]`, every `aws_securityhub_automation_rule.this[...]` and, where it existed, `aws_macie2_classification_export_configuration.this[0]`. Nothing else changes: detector, Security Hub account, standards, disabled controls and the export lifecycle rule stay.
- `audit/security-org-config`: additions only — destination and wait, aggregator, rules, one `aws_securityhub_member` per existing account and for the management account, the disabled controls of the Audit account, the Macie export when enabled. The detector's `finding_publishing_frequency` shows no diff at the default. The management account id comes from `management_account_id` in `env/accounts.hcl` when set, otherwise from the organization unit; with `enable_organization = false` the key is required, or the management account is not enrolled.
- `audit/monitoring`: additions only — SNS key and topics, subscriptions, the GuardDuty and Security Hub rules, the findings log group, the dashboard `TLZ-Audit-Findings`.

The run order follows the dependencies: logging, security, security-org-config, monitoring. No `moved` block and no import: the resources change account, which no state move can express, and every destroyed object is a configuration, not data. The findings already exported stay where they are — same bucket, same prefixes `guardduty/AWSLogs/<account>/GuardDuty/<region>/...` and `macie/classification-results/` — and the Audit export continues under the same prefix; the lifecycle rules of the prefix are unchanged.

Within one run the management export is destroyed minutes before the Audit export exists. That gap concerns the management account's own findings only (member findings had no export before), and the management alerting rules stay up throughout. The management account becomes a member of the Audit administrator, so its GuardDuty and Security Hub findings also reach the Audit rules: a management finding can alert twice (once per account) while both rule sets exist.

Every email address in `sns_email_targets` receives a second subscription confirmation, from the Audit account's topics, unless `audit_sns_email_targets` names other addresses.

To keep today's layout, set `security_finding_consumers_in_audit = false` in `env/common.hcl` **before** upgrading: no unit then plans a change (the management security unit reports the export beside a designated administrator as a warning, by design). Rollback after the move: set the key to `false` and apply — the Audit resources are destroyed and the management ones re-created in the same run; the bucket and key grants for the Audit account stay until its id leaves `finding_export_source_account_ids`, which is harmless.

What only a real organization shows: that the Audit destination reaches `PUBLISHING` with the management bucket and key after the move, that every active account and the management account appear as GuardDuty and Security Hub members of the Audit administrator, and that a member's Security Hub finding fires the Audit rule. Check these with a live check of your own after the first apply.

## Migrating to the New TLS Listener Floor

A load balancer listener whose `protocol` is `HTTPS` or `TLS` and which names no
`ssl_policy` now gets `ELBSecurityPolicy-TLS13-1-2-2021-06` (TLS 1.2 minimum)
instead of the ELB service default `ELBSecurityPolicy-2016-08` (which still
negotiates TLS 1.0 and 1.1). A listener that already names its own `ssl_policy`
is unaffected.

To find every listener that will move to the new default, list the
`load_balancers` entries in `env/common.hcl` whose listeners have
`protocol = "HTTPS"` or `protocol = "TLS"` and no `ssl_policy` line.
`terragrunt plan` shows the change as an in-place update of the listener's
`ssl_policy` attribute — no replacement.

To keep the previous behaviour for a specific listener, set the policy
explicitly:

```hcl
ssl_policy = "ELBSecurityPolicy-2016-08"
```

## Leaving IMDSv1 Reachable on a Launch Template

A launch template entry's `http_tokens` defaults to `"required"` (IMDSv2).
Setting `http_tokens = "optional"` on an entry leaves IMDSv1 reachable on every
instance started from that template: any process that reaches the instance's
link-local metadata address reads the instance role's credentials without a
signed token.

`modules/ec2-compute` does not refuse the value. It warns on every
`terragrunt plan` and `terragrunt apply`, naming the templates, and
`terraform test` fails. To silence that warning for one template, add its
name to the list for its collection in `env/common.hcl`:

- `firewall_imdsv1_acknowledged_launch_templates`
- `workload_imdsv1_acknowledged_launch_templates`
- `directory_config_imdsv1_acknowledged_launch_templates`

Each name silences the warning for that one template only; every other
`optional` template still warns. Acknowledging changes nothing on the launch
template itself: IMDSv1 stays reachable there for as long as the name is on
the list. A name that is not a template of that collection, or that names a
template already on `"required"`, fails validation.

To go back, set `http_tokens = "required"` on the entry and remove its name
from the list in the same change; the name left behind on its own fails
validation.

## Troubleshooting

| Problem | Solution |
|---|---|
| Cannot assume IAM Role | Check `account_access_role_name`, role existence, trust policy |
| ConstraintViolationException on account creation | AWS concurrent limit — retry with `terragrunt apply` |
| ConstraintViolationException "You have delegated administrator/s for this service" when disabling service access | `enable_audit_manager` was switched off while the Audit account is still registered as its delegated administrator. Apply `stacks/management/security` first, then the organization-wide run: [Switching Audit Manager off](#switching-audit-manager-off) |
| ResourceAlreadyExistsException on a service quota request | An increase request for that quota is already open (Service Quotas allows one per quota). Import it, then apply again: in `stacks/management/service-quotas`, `terragrunt import 'aws_servicequotas_service_quota.this["vpc/L-F678F1CE"]' vpc/L-F678F1CE` for the `vpc` / `L-F678F1CE` entry; see [Recovering an Open Request](../modules/service-quotas/README.md#recovering-an-open-request) |
| QuotaExceededException on a service quota request | The account's cap on concurrently open increase requests is reached. Hard stop, not retried — wait until open requests are approved or closed, then apply again |
| ResourceNotFoundException for Control Tower | Corrupted state — delete via `aws controltower delete-landing-zone` |
| Module dependency warning | Enable the required upstream module |
| Macie warning in aws-eusc | Expected — Macie is auto-skipped. Set `enable_macie = false` to suppress |
| State lock conflict | `terraform force-unlock <LOCK_ID>` |

## Post-Deployment Finalization

After deploying all stacks, perform these manual verification steps:

### 1. Confirm SNS Email Subscriptions
SNS email subscriptions require manual confirmation. Check your inbox for confirmation emails from AWS and click the confirmation links.

### 2. Verify Cross-Account SSM Parameters
```bash
# The accounts stack writes two parameters per account under /tlz/accounts/:
#   /tlz/accounts/<ACCOUNT-NAME>/metadata — JSON record (account ID, name, OU, email)
#   /tlz/accounts/<ACCOUNT-NAME>/id       — plain account ID; the parameter the
#                                           cross-account stacks resolve at parse time
aws ssm get-parameters-by-path --path "/tlz/accounts" --recursive --region eu-central-1

# Full JSON record for a single account
aws ssm get-parameter --name "/tlz/accounts/<ACCOUNT-NAME>/metadata" --region eu-central-1

# Plain account ID, exactly as the cross-account stacks read it
aws ssm get-parameter --name "/tlz/accounts/<ACCOUNT-NAME>/id" \
  --query Parameter.Value --output text --region eu-central-1
```

### 3. Validate Config Recorder Status
```bash
# Verify Config Recorder is running in all member accounts
for account in Audit Log-Archive SharedServices Network Perimeter; do
  echo "=== $account ==="
  aws configservice describe-configuration-recorder-status \
    --profile $account --region eu-central-1
done
```

### 4. Drift-Free Validation
```bash
cd stacks
terragrunt run --all -- plan
# Expected: "No changes. Your infrastructure matches the configuration."
```

## Further reading

- [Getting Started](getting-started.md) — Step-by-step setup and first deployment
- [Configuration Reference](configuration-reference.md) — Full variable reference with types, defaults and validations
- [Customizations](customizations.md) — Extend the landing zone with your own Terraform modules
- [Importing the Existing Deployment](import-existing-deployment.md) — One-time runbook: import the 46 objects of an existing deployment into state before the first organization-wide apply
