# Governed EC2 instance from the golden AMI.
# Tags come from the request's provider default_tags (applied to the instance and its volumes),
# so this module does not take tag variables.

locals {
  full_name = "${var.name}-${var.environment}"
}

data "aws_region" "current" {}

data "aws_partition" "current" {}

# Plain String / StringList parameters written by the foundation; insecure_value avoids the sensitive marking.
data "aws_ssm_parameter" "golden_ami" {
  name = "/sbd/golden-ami/al2023"
}

data "aws_ssm_parameter" "private_subnet_ids" {
  name = "/sbd/network/private_subnet_ids"
}

data "aws_ssm_parameter" "vpc_id" {
  name = "/sbd/network/vpc_id"
}

locals {
  ami_id            = data.aws_ssm_parameter.golden_ami.insecure_value
  private_subnet_id = split(",", data.aws_ssm_parameter.private_subnet_ids.insecure_value)[0]
  vpc_id            = data.aws_ssm_parameter.vpc_id.insecure_value
}

data "aws_iam_policy_document" "assume_ec2" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = "${local.full_name}-ec2"
  path               = "/sbd/"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "this" {
  name = "${local.full_name}-ec2"
  path = "/sbd/"
  role = aws_iam_role.this.name
}

resource "aws_security_group" "this" {
  name        = "${local.full_name}-ec2"
  description = "Governed EC2 ${local.full_name}: no ingress (access through SSM), all egress"
  vpc_id      = local.vpc_id

  tags = {
    Name = "${local.full_name}-ec2"
  }
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.this.id
  description       = "All outbound traffic"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_instance" "this" {
  ami                         = local.ami_id
  instance_type               = var.instance_type
  subnet_id                   = local.private_subnet_id
  vpc_security_group_ids      = [aws_security_group.this.id]
  iam_instance_profile        = aws_iam_instance_profile.this.name
  associate_public_ip_address = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 20
    encrypted   = true

    tags = {
      Name = local.full_name
    }
  }

  tags = {
    Name = local.full_name
  }

  depends_on = [aws_iam_role_policy_attachment.ssm_core]
}
