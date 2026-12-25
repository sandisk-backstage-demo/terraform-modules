variable "name" {
  description = "Request name. 3-20 characters: a lowercase letter, then lowercase letters, numbers or dashes."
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

variable "instance_type" {
  description = "EC2 instance type. Only approved sizes are allowed (policy enforces the same list)."
  type        = string
  default     = "t3a.medium"

  validation {
    condition     = contains(["t3a.medium", "t3a.large"], var.instance_type)
    error_message = "instance_type must be one of the approved sizes: t3a.medium, t3a.large."
  }
}
