variable "name" {
  description = "Request name. 3-20 characters: a lowercase letter, then lowercase letters, numbers or dashes. Used for the ECR repository, ECS service and DNS name."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.name))
    error_message = "name must match ^[a-z][a-z0-9-]{2,19}$ (3-20 characters, lowercase letters, numbers and dashes, starting with a letter)."
  }
}

variable "environment" {
  description = "Environment: dev, staging or prod."
  type        = string
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "size" {
  description = "Task size: small = 256 CPU / 512 MiB, medium = 512 CPU / 1024 MiB."
  type        = string
  default     = "small"
  validation {
    condition     = contains(["small", "medium"], var.size)
    error_message = "size must be one of: small, medium."
  }
}

variable "db_instance_class" {
  description = "RDS instance class. Only approved classes are allowed (policy enforces the same list)."
  type        = string
  default     = "db.t4g.micro"
  validation {
    condition     = contains(["db.t4g.micro", "db.t4g.small"], var.db_instance_class)
    error_message = "db_instance_class must be one of: db.t4g.micro, db.t4g.small."
  }
}

variable "container_port" {
  description = "Port the container listens on. The ALB target group and health check use it."
  type        = number
  default     = 8000
  validation {
    condition     = var.container_port >= 1024 && var.container_port <= 65535
    error_message = "container_port must be between 1024 and 65535 (the container runs as a non-root user)."
  }
}

variable "desired_count" {
  description = "Number of running tasks. 1 keeps the demo minimal; use 2 to spread across both AZs."
  type        = number
  default     = 1

  validation {
    condition     = var.desired_count >= 1 && var.desired_count <= 2
    error_message = "desired_count must be 1 or 2."
  }
}

variable "internet_facing" {
  description = "Demo exception: put the ALB in the public subnets and open 80/443 to 0.0.0.0/0. Resources are tagged exposure = public; the policy allows this only when public_web_exception is enabled."
  type        = bool
  default     = false
}

variable "certificate_arn" {
  description = "ACM certificate for the HTTPS listener. Empty = the internal wildcard certificate from /sbd/acm/wildcard_cert_arn."
  type        = string
  default     = ""
}

variable "public_hostname" {
  description = "Hostname the certificate is issued for (for example sandiskdemo.finomics.ai). Used for service_url."
  type        = string
  default     = ""
}
