# Governed EKS cluster: wraps terraform-aws-modules/eks/aws v21 (input names per the v21.31.0 README).
# Tags come from the request's provider default_tags. The node launch template does not get
# provider default_tags automatically, so the same tags are read back with aws_default_tags
# and passed to launch_template_tags (nodes and their volumes get the 6 required tags).

data "aws_partition" "current" {}

data "aws_default_tags" "current" {}

# Plain String / StringList parameters written by the foundation; insecure_value avoids the sensitive marking.
data "aws_ssm_parameter" "vpc_id" {
  name = "/sbd/network/vpc_id"
}

data "aws_ssm_parameter" "private_subnet_ids" {
  name = "/sbd/network/private_subnet_ids"
}

locals {
  vpc_id             = data.aws_ssm_parameter.vpc_id.insecure_value
  private_subnet_ids = split(",", data.aws_ssm_parameter.private_subnet_ids.insecure_value)
  policy_arn_prefix  = "arn:${data.aws_partition.current.partition}:eks::aws:cluster-access-policy"
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "21.31.0"

  name               = var.name
  kubernetes_version = var.kubernetes_version

  vpc_id     = local.vpc_id
  subnet_ids = local.private_subnet_ids

  # The portal runs outside this VPC, so the public endpoint is on but limited to known CIDRs.
  endpoint_public_access       = true
  endpoint_public_access_cidrs = var.public_access_cidrs
  endpoint_private_access      = true

  authentication_mode = "API"

  # Keep the creator (the CI apply role) as admin so the pipeline can manage the cluster.
  enable_cluster_creator_admin_permissions = true

  access_entries = merge({
    admin = {
      principal_arn = var.admin_principal_arn
      policy_associations = {
        admin = {
          policy_arn = "${local.policy_arn_prefix}/AmazonEKSClusterAdminPolicy"
          access_scope = {
            type = "cluster"
          }
        }
      }
    }
    backstage = {
      principal_arn = var.backstage_role_arn
      policy_associations = {
        view = {
          policy_arn = "${local.policy_arn_prefix}/AmazonEKSViewPolicy"
          access_scope = {
            type = "cluster"
          }
        }
      }
    }
    }, {
    # People who open the cluster in the AWS console (Resources / Compute tabs).
    # Read-only on every Kubernetes resource, cluster scope.
    for i, arn in var.console_view_principal_arns : "console-view-${i}" => {
      principal_arn = arn
      policy_associations = {
        view = {
          policy_arn = "${local.policy_arn_prefix}/AmazonEKSAdminViewPolicy"
          access_scope = {
            type = "cluster"
          }
        }
      }
    }
  })

  addons = {
    coredns = {}
    eks-pod-identity-agent = {
      before_compute = true
    }
    kube-proxy = {}
    vpc-cni = {
      before_compute = true
    }
  }

  # IAM paths: everything the module creates lives under /sbd/.
  iam_role_path          = "/sbd/"
  node_iam_role_path     = "/sbd/"
  encryption_policy_path = "/sbd/"

  eks_managed_node_groups = {
    default = {
      ami_type       = "AL2023_x86_64_STANDARD"
      instance_types = [var.node_instance_type]

      min_size     = var.node_count
      max_size     = var.node_count
      desired_size = var.node_count

      subnet_ids    = local.private_subnet_ids
      iam_role_path = "/sbd/"

      launch_template_tags = data.aws_default_tags.current.tags
    }
  }
}
