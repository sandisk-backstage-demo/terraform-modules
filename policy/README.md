# Sandisk IDP guardrail policies (OPA / Conftest)

These policies check a Terraform plan (`terraform show -json plan.out`) and an
Infracost estimate before any request is applied. They implement Phase 4 of
`Sandisk-IDP-Implementation-Guide.md`, using the contract values from sections
3.4 and 3.5.

```
policy/
  data/limits.json        approved values and limits (single source of truth)
  main/                   package main: plan checks (input = Terraform plan JSON)
  budget/                 package budget: cost check (input = Infracost JSON)
  examples/               sample plans, Infracost output and run-time data
  golden-paths/           per-template plan and Infracost samples with their tests
```

Every deny message has the form `<address>: <problem>. Allowed: <list>`, for example:

```
module.request.aws_instance.app: instance type "t3.2xlarge" is not approved. Allowed: t3a.medium, t3a.large
```

## Rules

Plan rules apply only to resources being created or updated (`change.actions`
contains `create` or `update`). Deletes are ignored.

| File | Resource | Denies when |
|---|---|---|
| `main/region.rego` | `aws` provider config | the provider `region` constant is not `approved_region` |
| | any resource | `change.after.region` is set and is not `approved_region` |
| `main/tags.rego` | any resource with `tags_all` | a tag in `required_tags` is missing or empty |
| | | a tag listed in `allowed_tag_values` has another value |
| | | a tag listed in `tag_value_patterns` does not match its regex |
| `main/ec2.rego` | `aws_instance` | `instance_type` is not in `approved_ec2_types` |
| | | `ami` is not in `approved_amis` (run-time data; denies all if absent) |
| | | `associate_public_ip_address` is `true` |
| `main/rds.rego` | `aws_db_instance` | `instance_class` is not in `approved_rds_classes` |
| | | `publicly_accessible` is `true` |
| | | `storage_encrypted` is not `true` |
| `main/ecs.rego` | `aws_ecs_task_definition` | `"<cpu>/<memory>"` is not in `approved_ecs_sizes` |
| `main/eks.rego` | `aws_eks_node_group` | an entry of `instance_types` is not in `approved_eks_node_types` |
| | | `scaling_config.min_size` < `eks_min_nodes` or `max_size` > `eks_max_nodes` |
| `main/network.rego` | `aws_vpc_security_group_ingress_rule` | `cidr_ipv4` is in `denied_ingress_cidrs` |
| | `aws_security_group` | an inline `ingress` block has a CIDR in `denied_ingress_cidrs` |
| | `aws_security_group_rule` | `type` is `ingress` and `cidr_blocks` has a CIDR in `denied_ingress_cidrs` (the EKS community module creates its rules this way) |
| | `aws_lb` | `internal` is `false` (internet-facing) |
| `budget/budget.rego` | Infracost JSON | `totalMonthlyCost` > `budget_limits[request_environment]` |

`main/helpers.rego` holds the shared functions (`changes_of_type`, `after`,
`in_list`, `format_msg`, ...). Helper names must not start with `deny`, `warn`
or `violation`, because conftest treats those as checks.

Each rule file has a `*_test.rego` next to it with passing and failing cases.

## Data

Conftest loads data files at the data root, so keys are read as `data.<key>`.

`data/limits.json`:

| Key | Value |
|---|---|
| `approved_region` | `us-east-1` |
| `approved_ec2_types` | `t3a.medium`, `t3a.large` |
| `approved_rds_classes` | `db.t4g.micro`, `db.t4g.small` |
| `approved_ecs_sizes` | `256/512`, `512/1024` (`cpu/memory`) |
| `approved_eks_node_types` | `m6i.large`, `m6i.xlarge` |
| `eks_min_nodes` / `eks_max_nodes` | `2` / `4` |
| `denied_ingress_cidrs` | `0.0.0.0/0` |
| `required_tags` | `owner`, `business_unit`, `department_name`, `application`, `department_number`, `environment` |
| `allowed_tag_values` | `business_unit`: Flash, Storage, Corporate-IT; `department_name`: Cloud-Infrastructure, Platform-Engineering, Data; `department_number`: 1001, 1002, 1003; `environment`: dev, staging, prod |
| `tag_value_patterns` | `application`: `^[a-z][a-z0-9-]{1,30}$` |
| `budget_limits` | `dev` 300, `staging` 600, `prod` 1500 (USD per month) |

Run-time data, written by the pipeline per request (sample in
`examples/policy-data.json`):

| Key | Meaning |
|---|---|
| `approved_amis` | golden AMI IDs (sample `ami-0123456789abcdef0`) |
| `request_environment` | environment of the request, selects the budget limit |

`approved_amis` is kept out of `limits.json` so the two data files never define
the same key.

## Run locally

Install conftest (0.71.1 was used here), then run from `repos/terraform-modules`:

```sh
# unit tests
conftest verify -p policy/main   -d policy/data
conftest verify -p policy/budget -d policy/data

# sample plans: the compliant plan passes, the non-compliant one prints 2 denies
conftest test policy/examples/plan-compliant.json    -p policy/main -d policy/data -d policy/examples/policy-data.json --namespace main
conftest test policy/examples/plan-noncompliant.json -p policy/main -d policy/data -d policy/examples/policy-data.json --namespace main

# sample Infracost output: within budget passes, over budget denies
conftest test policy/examples/cost-within-budget.json -p policy/budget -d policy/data -d policy/examples/policy-data.json --namespace budget
conftest test policy/examples/cost-over-budget.json   -p policy/budget -d policy/data -d policy/examples/policy-data.json --namespace budget
```

Expected output for the non-compliant plan:

```
FAIL - policy/examples/plan-noncompliant.json - main - module.request.aws_instance.app: instance type "t3.2xlarge" is not approved. Allowed: t3a.medium, t3a.large
FAIL - policy/examples/plan-noncompliant.json - main - module.request.aws_instance.app: required tag "department_number" is missing. Allowed: owner, business_unit, department_name, application, department_number, environment
19 tests, 17 passed, 0 warnings, 2 failures, 0 exceptions
```
## Golden-path samples
`golden-paths/samples/<case>/plan.json` are Terraform plans for the requests the
three templates render (`aws-ec2-governed` -> `modules/ec2-governed`,
`aws-ecs-api` -> `modules/ecs-api-service`, `aws-eks-cluster` ->
`modules/eks-cluster`). They were written by hand from the modules (no AWS
access), with every resource the module creates and the provider `default_tags`
in `tags_all`. `cost.json` files are Infracost breakdowns at list price.
| Case | Expected |
|---|---|
| `ec2_compliant`, `ecs_compliant`, `eks_compliant` | pass |
| `ec2_noncompliant` | 3 denies: size `t3.2xlarge`, non-golden AMI, public IP |
| `ec2_bad_tags` | 10 denies: `department_number` missing and `application` pattern, on each of the 5 taggable resources |
| `ecs_noncompliant` | 6 denies: task `1024/2048`, `db.r6g.large`, public and unencrypted RDS, internet-facing ALB, ALB ingress from `0.0.0.0/0` |
| `eks_noncompliant` | 4 denies: `m6i.4xlarge`, `min_size` 1, `max_size` 6, node SG rule ingress from `0.0.0.0/0` |
| `eks_budget_denied` (4 x m6i.xlarge) | pass (approved type and count; only the budget check blocks it) |
| `ec2_cost` ($31.97), `ecs_cost` ($48.83), `eks_cost` ($217.36, 2 x m6i.large), `eks_cost_3_large` ($289.04) | pass in dev |
| `eks_cost_4_large` ($360.72), `eks_cost_2_xlarge` ($357.52) | deny in dev, pass in staging |
| `eks_cost_3_xlarge` ($499.28) | deny in dev, pass in staging |
| `eks_cost_over_budget` ($641.04, 4 x m6i.xlarge) | deny in dev and staging, pass in prod |
`golden_paths_test.rego` and `budget_golden_paths_test.rego` compare the full
deny set of each sample, so a false positive fails the test too. Run all unit
and golden-path tests together:
```sh
conftest verify -p policy/main -p policy/budget -p policy/golden-paths -d policy/data -d policy/golden-paths
```
Or check one sample the way CI does:
```sh
conftest test policy/golden-paths/samples/eks_noncompliant/plan.json -p policy/main -d policy/data -d policy/examples/policy-data.json --namespace main
```
Budget note: with the dev limit of $300, an EKS request passes only with 2 or 3
x `m6i.large` (about $217 and $289). 4 x `m6i.large` (about $361) or any
`m6i.xlarge` choice in dev is denied by the budget check.

## Run in CI

The plan workflow checks out this repository next to the request, then:

```sh
terraform plan -out plan.out
terraform show -json plan.out > plan.json
# write policy-data.json with approved_amis and request_environment
conftest test plan.json -p policy/main -d policy/data -d policy-data.json --namespace main

infracost breakdown --path plan.json --format json --out-file cost.json
conftest test cost.json -p policy/budget -d policy/data -d policy-data.json --namespace budget
```

`conftest test` exits non-zero on any deny, which fails the job and blocks the
apply. Run `conftest verify` for both packages in the policy repository's own
CI so rule changes are tested before use.
