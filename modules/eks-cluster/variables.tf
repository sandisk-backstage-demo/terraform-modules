variable "name" {
  description = "Request name. Used as the EKS cluster name. 3-20 characters, lowercase letters, numbers and dashes."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.name))
    error_message = "name must match ^[a-z][a-z0-9-]{2,19}$ (3-20 characters, lowercase letters, numbers and dashes)."
  }
}

variable "environment" {
  description = "Environment: dev, staging or prod."
  type        = string

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of dev, staging, prod."
  }
}

variable "node_instance_type" {
  description = "Instance type of the managed node group. Approved: m6a.large, m6a.xlarge."
  type        = string
  default     = "m6a.large"

  validation {
    condition     = contains(["m6a.large", "m6a.xlarge"], var.node_instance_type)
    error_message = "node_instance_type must be one of m6a.large, m6a.xlarge."
  }
}

variable "node_count" {
  description = "Number of nodes (min = max = desired). Approved: 2 to 4."
  type        = number
  default     = 2

  validation {
    condition     = var.node_count >= 2 && var.node_count <= 4 && floor(var.node_count) == var.node_count
    error_message = "node_count must be a whole number from 2 to 4."
  }
}

variable "kubernetes_version" {
  description = "Kubernetes <major>.<minor> version. Default is the latest version in EKS standard support."
  type        = string
  default     = "1.37"

  validation {
    condition     = can(regex("^1\\.[0-9]{2}$", var.kubernetes_version))
    error_message = "kubernetes_version must look like 1.37."
  }
}

variable "admin_principal_arn" {
  description = "IAM principal ARN that gets AmazonEKSClusterAdminPolicy (cluster scope)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/", var.admin_principal_arn))
    error_message = "admin_principal_arn must be an IAM role or user ARN."
  }
}

variable "backstage_role_arn" {
  description = "IAM role ARN of the Backstage portal. Gets AmazonEKSViewPolicy (cluster scope) for the Kubernetes plugin."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/", var.backstage_role_arn))
    error_message = "backstage_role_arn must be an IAM role ARN."
  }
}

variable "public_access_cidrs" {
  description = "CIDRs allowed to reach the public API endpoint (portal NAT IP and presenter IP)."
  type        = list(string)

  validation {
    condition     = length(var.public_access_cidrs) > 0 && alltrue([for c in var.public_access_cidrs : can(cidrhost(c, 0)) && (c != "0.0.0.0/0" || var.allow_api_from_anywhere)])
    error_message = "public_access_cidrs must be valid CIDRs; 0.0.0.0/0 needs allow_api_from_anywhere = true."
  }
}

variable "console_view_principal_arns" {
  description = "IAM role ARNs that get AmazonEKSAdminViewPolicy (read-only, cluster scope) so they can see nodes and workloads in the AWS console. For IAM Identity Center roles use the full ARN with its path: arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_<permission-set>_<id> (EKS rejects the path-less form)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.console_view_principal_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/", a))])
    error_message = "console_view_principal_arns must be IAM role ARNs."
  }
}

variable "allow_api_from_anywhere" {
  description = "Demo exception: allow 0.0.0.0/0 in public_access_cidrs (the API still needs AWS IAM credentials and an access entry)."
  type        = bool
  default     = false
}
