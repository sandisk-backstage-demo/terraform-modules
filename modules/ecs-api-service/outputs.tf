output "service_url" {
  description = "HTTPS URL of the service (internal DNS, wildcard certificate)."
  value       = "https://${local.fqdn}"
}

output "ecr_repository_url" {
  description = "ECR repository URL. build.yml pushes <url>:latest and <url>:<sha>."
  value       = aws_ecr_repository.this.repository_url
}

output "cluster_name" {
  description = "ECS cluster name (<name>-<env>)."
  value       = aws_ecs_cluster.this.name
}

output "service_name" {
  description = "ECS service name (<name>)."
  value       = aws_ecs_service.this.name
}

output "alb_arn" {
  description = "Internal ALB ARN."
  value       = aws_lb.this.arn
}

output "alb_dns_name" {
  description = "Internal ALB DNS name."
  value       = aws_lb.this.dns_name
}

output "db_arn" {
  description = "RDS instance ARN."
  value       = aws_db_instance.this.arn
}

output "db_endpoint" {
  description = "RDS endpoint (host:port)."
  value       = aws_db_instance.this.endpoint
}

output "db_secret_arn" {
  description = "ARN of the RDS-managed master user secret. The password itself never appears in Terraform state."
  value       = local.db_secret_arn
}
