# eks-cluster

Governed EKS cluster for the Sandisk IDP demo. Wraps
[`terraform-aws-modules/eks/aws`](https://registry.terraform.io/modules/terraform-aws-modules/eks/aws/21.31.0)
pinned to `21.31.0` (major v21; input names follow the v21 README: `name`, `kubernetes_version`,
`endpoint_public_access`, `endpoint_public_access_cidrs`, `access_entries`, `addons`).

## What it creates

- EKS control plane in the private subnets from SSM `/sbd/network/private_subnet_ids` (VPC from `/sbd/network/vpc_id`).
- API endpoint: private on; public on but limited to `public_access_cidrs` (portal NAT IP + presenter IP). `0.0.0.0/0` is rejected.
- Authentication mode `API` (access entries only).
- Access entries:
  - `admin_principal_arn` → `AmazonEKSClusterAdminPolicy`, cluster scope.
  - `backstage_role_arn` → `AmazonEKSViewPolicy`, cluster scope (Backstage Kubernetes plugin).
  - Cluster creator stays admin (`enable_cluster_creator_admin_permissions = true`) so the CI apply role can manage the cluster.
- Add-ons: `vpc-cni`, `eks-pod-identity-agent` (before compute), `coredns`, `kube-proxy` (latest versions).
- One managed node group `default`: AL2023 x86_64, `min = max = desired = node_count`, in the private subnets.
- IAM role paths `/sbd/` (cluster role, node role, encryption policy).
- Secrets encryption with a module-created KMS key (module default).

Tags come from the request's provider `default_tags`. The node launch template does not inherit
provider default tags, so the module reads them with `data "aws_default_tags"` and passes them as
`launch_template_tags`; nodes and their volumes carry the same 6 tags.

## Inputs

| Name | Type | Rule |
|---|---|---|
| `name` | string | `^[a-z][a-z0-9-]{2,19}$`; used as the cluster name |
| `environment` | string | `dev`, `staging`, `prod` |
| `node_instance_type` | string | `m6i.large` (default), `m6i.xlarge` |
| `node_count` | number | 2 to 4, default 2 |
| `kubernetes_version` | string | default `1.37` (latest in EKS standard support) |
| `admin_principal_arn` | string | IAM role or user ARN |
| `backstage_role_arn` | string | IAM role ARN |
| `public_access_cidrs` | list(string) | non-empty, no `0.0.0.0/0` |

## Outputs

`cluster_name`, `cluster_endpoint` (portal `EKS_API_URL`), `cluster_certificate_authority_data` (portal `EKS_CA_DATA`).

## Usage

```hcl
module "eks" {
  source              = "git::https://github.com/sandisk-backstage-demo/terraform-modules.git//modules/eks-cluster?ref=v0.1.0"
  name                = "sandisk-demo-eks"
  environment         = "dev"
  node_instance_type  = "m6i.large"
  node_count          = 2
  kubernetes_version  = "1.37"
  admin_principal_arn = "arn:aws:iam::704019167181:role/sbd-eks-admin"
  backstage_role_arn  = "arn:aws:iam::704019167181:role/sbd-backstage-eks-read"
  public_access_cidrs = ["54.84.86.123/32", "42.106.16.190/32"]
}
```

## Access after apply

```bash
aws eks update-kubeconfig --name <name> --region us-east-1
kubectl get nodes
```
