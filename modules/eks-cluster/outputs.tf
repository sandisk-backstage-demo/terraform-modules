output "cluster_name" {
  description = "EKS cluster name."
  value       = module.eks.cluster_name
}

output "cluster_endpoint" {
  description = "Kubernetes API server endpoint (EKS_API_URL for the portal)."
  value       = module.eks.cluster_endpoint
}

output "cluster_certificate_authority_data" {
  description = "Base64 encoded cluster CA (EKS_CA_DATA for the portal)."
  value       = module.eks.cluster_certificate_authority_data
}
