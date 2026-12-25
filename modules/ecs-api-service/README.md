# ecs-api-service

Golden path 1 (Payment API). A container API on ECS Fargate behind an **internal** HTTPS ALB, with an RDS PostgreSQL database. RDS manages the master password in Secrets Manager, so the password never appears in Terraform state, logs, PRs or Backstage.

## Usage

Requests are written by the Backstage template `aws-ecs-api` into `infra-live/requests/ecs-api/<name>/main.tf`:

```hcl
module "app" {
  source            = "git::https://github.com/sandisk-backstage-demo/terraform-modules.git//modules/ecs-api-service?ref=v0.1.0"
  name              = "payment-api"
  environment       = "dev"
  size              = "small"
  db_instance_class = "db.t4g.micro"
}
```

Tags come from the request's provider `default_tags` (owner, business_unit, department_name, department_number, application, environment). The module sets no tags itself.

## Inputs

| Name | Type | Default | Rule |
|---|---|---|---|
| `name` | string | - | `^[a-z][a-z0-9-]{2,19}$` |
| `environment` | string | - | `dev`, `staging`, `prod` |
| `size` | string | `small` | `small` = 256 CPU / 512 MiB, `medium` = 512 CPU / 1024 MiB |
| `db_instance_class` | string | `db.t4g.micro` | `db.t4g.micro`, `db.t4g.small` |
| `container_port` | number | `8000` | 1024-65535 |

## Outputs

`service_url`, `ecr_repository_url`, `cluster_name`, `service_name`, `alb_arn`, `alb_dns_name`, `db_arn`, `db_endpoint`, `db_secret_arn`.

## What it creates

| Part | Details |
|---|---|
| Lookups | SSM `/sbd/network/vpc_id`, `/sbd/network/vpc_cidr`, `/sbd/network/private_subnet_ids`, `/sbd/dns/zone_id`, `/sbd/dns/zone_name`, `/sbd/acm/wildcard_cert_arn` (read with `insecure_value`) |
| ECR | repository `<name>`, mutable tags, scan on push, `force_delete = true` (demo) |
| Logs | `/sbd/ecs/<name>`, 7 days |
| Security groups | ALB: 443 and 80 from the VPC CIDR. Service: `container_port` from the ALB SG. DB: 5432 from the service SG |
| Database | PostgreSQL 17 (newest major listed for `db.t4g` in the AWS instance-class support table; 18 exists on RDS but is not listed for `db.t4g` yet), `db_name = app`, `username = appadmin`, managed master password, encrypted gp3 20 GB, private, 1-day backups, no final snapshot |
| IAM (`/sbd/`) | Execution role: `AmazonECSTaskExecutionRolePolicy` + `secretsmanager:GetSecretValue` on the DB secret only. Task role: no permissions |
| ECS | Cluster `<name>-<env>` with Container Insights. Fargate task `<name>-<env>`, image `<ecr>:latest`. Service `<name>`, `desired_count` tasks (default 1, max 2), private subnets, no public IP |
| ALB | Internal `<name>-<env>`. 80 redirects to 443 (`HTTP_301`). 443 uses `ELBSecurityPolicy-TLS13-1-2-2021-06` and the wildcard cert. Target group `ip`, health check `/health`, deregistration delay 30 s |
| DNS | `<name>.demo.sandisk.internal` alias to the ALB |

## How the app gets its database credentials

The task definition passes `DB_HOST`, `DB_NAME=app` and `DB_SSLMODE=require` as plain environment variables. `DB_USER` and `DB_PASSWORD` come from the secret through ECS `secrets` (`<secret_arn>:username::` and `<secret_arn>:password::`). ECS reads them with the execution role at task start. The app itself never calls AWS.

RDS for PostgreSQL 15 and later forces SSL, so the app must connect with `sslmode=require`.

## First apply

The ECR repository starts empty, so the tasks fail to pull `:latest` until the app's `build.yml` runs. `apply.yml` starts that build after apply. The first push to the app repo skips the build with a notice because the ECR repository does not exist yet.

## Adding the next golden path

Copy this folder, change the resources, keep the same pattern: inputs validated against the approved lists in `policy/data/limits.json`, lookups from the foundation SSM parameters, IAM under `/sbd/`, no tags in the module. Then add a template under `backstage-catalog/templates/` and tag a new module release.
