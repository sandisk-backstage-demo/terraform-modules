# Python API on ECS Fargate behind an internal HTTPS ALB, with an RDS PostgreSQL
# database whose master password is managed by RDS in Secrets Manager.
# Tags come from the request's provider default_tags, not from module variables.

locals {
  full_name = "${var.name}-${var.environment}"

  sizes = {
    small  = { cpu = 256, memory = 512 }
    medium = { cpu = 512, memory = 1024 }
  }
  cpu    = local.sizes[var.size].cpu
  memory = local.sizes[var.size].memory

  vpc_id             = data.aws_ssm_parameter.vpc_id.insecure_value
  vpc_cidr           = data.aws_ssm_parameter.vpc_cidr.insecure_value
  private_subnet_ids = split(",", data.aws_ssm_parameter.private_subnet_ids.insecure_value)
  zone_id            = data.aws_ssm_parameter.zone_id.insecure_value
  zone_name          = data.aws_ssm_parameter.zone_name.insecure_value
  cert_arn           = var.certificate_arn != "" ? var.certificate_arn : data.aws_ssm_parameter.wildcard_cert_arn.insecure_value
  fqdn               = var.public_hostname != "" ? var.public_hostname : "${var.name}.${local.zone_name}"

  # Demo exception: an internet-facing ALB in the public subnets, open on 80/443.
  # Tagged exposure = public so the policy exception applies to these resources only.
  public_subnet_ids = split(",", data.aws_ssm_parameter.public_subnet_ids.insecure_value)
  alb_ingress_cidr  = var.internet_facing ? "0.0.0.0/0" : local.vpc_cidr
  exposure_tags     = var.internet_facing ? { exposure = "public" } : {}

  db_secret_arn = aws_db_instance.this.master_user_secret[0].secret_arn
}

# ---------------------------------------------------------------------------
# Lookups (written by the foundation; plain String / StringList parameters)
# ---------------------------------------------------------------------------

data "aws_region" "current" {}

data "aws_ssm_parameter" "vpc_id" {
  name = "/sbd/network/vpc_id"
}

data "aws_ssm_parameter" "public_subnet_ids" {
  name = "/sbd/network/public_subnet_ids"
}

data "aws_ssm_parameter" "vpc_cidr" {
  name = "/sbd/network/vpc_cidr"
}

data "aws_ssm_parameter" "private_subnet_ids" {
  name = "/sbd/network/private_subnet_ids"
}

data "aws_ssm_parameter" "zone_id" {
  name = "/sbd/dns/zone_id"
}

data "aws_ssm_parameter" "zone_name" {
  name = "/sbd/dns/zone_name"
}

data "aws_ssm_parameter" "wildcard_cert_arn" {
  name = "/sbd/acm/wildcard_cert_arn"
}

# ---------------------------------------------------------------------------
# ECR and logs
# ---------------------------------------------------------------------------

resource "aws_ecr_repository" "this" {
  name                 = var.name
  image_tag_mutability = "MUTABLE"
  force_delete         = true # demo: destroy removes the images too

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/sbd/ecs/${var.name}"
  retention_in_days = 7
}

# ---------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------

resource "aws_security_group" "alb" {
  name        = "${local.full_name}-alb"
  description = "ALB for ${local.full_name}: HTTPS and HTTP from the VPC"
  vpc_id      = local.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = var.internet_facing ? "HTTPS from the internet (demo)" : "HTTPS from the VPC"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = local.alb_ingress_cidr
  tags              = local.exposure_tags
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  description       = var.internet_facing ? "HTTP from the internet, redirected to HTTPS (demo)" : "HTTP from the VPC (redirected to HTTPS)"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = local.alb_ingress_cidr
  tags              = local.exposure_tags
}

resource "aws_vpc_security_group_egress_rule" "alb_to_service" {
  security_group_id            = aws_security_group.alb.id
  description                  = "To the service tasks"
  ip_protocol                  = "tcp"
  from_port                    = var.container_port
  to_port                      = var.container_port
  referenced_security_group_id = aws_security_group.service.id
}

resource "aws_security_group" "service" {
  name        = "${local.full_name}-svc"
  description = "ECS tasks for ${local.full_name}: container port from the ALB"
  vpc_id      = local.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "service_from_alb" {
  security_group_id            = aws_security_group.service.id
  description                  = "Container port from the ALB"
  ip_protocol                  = "tcp"
  from_port                    = var.container_port
  to_port                      = var.container_port
  referenced_security_group_id = aws_security_group.alb.id
}

# Tasks pull images from ECR, read the secret and write logs through the NAT gateway.
resource "aws_vpc_security_group_egress_rule" "service_all" {
  security_group_id = aws_security_group.service.id
  description       = "All outbound (ECR, Secrets Manager, CloudWatch Logs, database)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_security_group" "db" {
  name        = "${local.full_name}-db"
  description = "RDS for ${local.full_name}: PostgreSQL from the service tasks"
  vpc_id      = local.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_service" {
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL from the service tasks"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.service.id
}

# ---------------------------------------------------------------------------
# Database (RDS PostgreSQL; RDS manages the master password in Secrets Manager)
# ---------------------------------------------------------------------------

resource "aws_db_subnet_group" "this" {
  name       = local.full_name
  subnet_ids = local.private_subnet_ids
}

resource "aws_db_instance" "this" {
  identifier     = local.full_name
  engine         = "postgres"
  engine_version = "18" # PostgreSQL 18.x is orderable for db.t4g.micro in us-east-1
  instance_class = var.db_instance_class

  db_name                     = "app"
  username                    = "appadmin"
  manage_master_user_password = true

  allocated_storage   = 20
  storage_type        = "gp3"
  storage_encrypted   = true
  publicly_accessible = false

  db_subnet_group_name   = aws_db_subnet_group.this.name
  vpc_security_group_ids = [aws_security_group.db.id]

  auto_minor_version_upgrade = true
  backup_retention_period    = 1
  skip_final_snapshot        = true
  deletion_protection        = false
  apply_immediately          = true
}

# ---------------------------------------------------------------------------
# IAM (path /sbd/)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${local.full_name}-exec"
  path               = "/sbd/"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "execution_managed" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_db_secret" {
  statement {
    sid       = "ReadDbSecretOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [local.db_secret_arn]
  }
}

resource "aws_iam_role_policy" "execution_db_secret" {
  name   = "read-db-secret"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_db_secret.json
}

# Task role: no permissions. The app makes no AWS API calls.
resource "aws_iam_role" "task" {
  name               = "${local.full_name}-task"
  path               = "/sbd/"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

# ---------------------------------------------------------------------------
# ECS cluster, task definition, service
# ---------------------------------------------------------------------------

resource "aws_ecs_cluster" "this" {
  name = local.full_name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "this" {
  family                   = local.full_name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = local.cpu
  memory                   = local.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode([
    {
      name      = var.name
      image     = "${aws_ecr_repository.this.repository_url}:latest"
      essential = true
      portMappings = [
        {
          containerPort = var.container_port
          protocol      = "tcp"
        }
      ]
      environment = [
        { name = "SERVICE_NAME", value = var.name },
        { name = "DB_HOST", value = aws_db_instance.this.address },
        { name = "DB_NAME", value = "app" },
        { name = "DB_SSLMODE", value = "require" },
      ]
      secrets = [
        { name = "DB_USER", valueFrom = "${local.db_secret_arn}:username::" },
        { name = "DB_PASSWORD", valueFrom = "${local.db_secret_arn}:password::" },
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.this.name
          awslogs-region        = data.aws_region.current.region
          awslogs-stream-prefix = var.name
        }
      }
    }
  ])
}

resource "aws_ecs_service" "this" {
  name                              = var.name
  cluster                           = aws_ecs_cluster.this.id
  task_definition                   = aws_ecs_task_definition.this.arn
  desired_count                     = var.desired_count
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 60

  network_configuration {
    subnets          = local.private_subnet_ids
    security_groups  = [aws_security_group.service.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.this.arn
    container_name   = var.name
    container_port   = var.container_port
  }

  depends_on = [aws_lb_listener.https]
}

# ---------------------------------------------------------------------------
# Internal ALB with the wildcard certificate
# ---------------------------------------------------------------------------

resource "aws_lb" "this" {
  name               = local.full_name
  internal           = !var.internet_facing
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = var.internet_facing ? local.public_subnet_ids : local.private_subnet_ids
  tags               = local.exposure_tags
}

resource "aws_lb_target_group" "this" {
  name                 = local.full_name
  target_type          = "ip"
  port                 = var.container_port
  protocol             = "HTTP"
  vpc_id               = local.vpc_id
  deregistration_delay = 30

  health_check {
    path                = "/health"
    matcher             = "200"
    interval            = 15
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = local.cert_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this.arn
  }
}

# ---------------------------------------------------------------------------
# DNS: <name>.<zone> alias to the ALB. Skipped when the foundation has no
# private zone (/sbd/dns/zone_id = "none", see foundation dns.tf). Then the
# certificate name is reached through the SSM port forward and a hosts entry.
# ---------------------------------------------------------------------------

resource "aws_route53_record" "this" {
  count = local.zone_id == "none" ? 0 : 1

  zone_id = local.zone_id
  name    = local.fqdn
  type    = "A"

  alias {
    name                   = aws_lb.this.dns_name
    zone_id                = aws_lb.this.zone_id
    evaluate_target_health = true
  }
}
