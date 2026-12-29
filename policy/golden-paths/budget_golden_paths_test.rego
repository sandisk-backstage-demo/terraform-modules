package budget

import rego.v1

# Golden-path Infracost samples (samples/<case>/cost.json, loaded as
# data.samples.<case>). Limits come from policy/data/limits.json.
# EKS: one sample per form combination (m6a.large/m6a.xlarge x 2/3/4 nodes).
# In dev ($300) only 2 or 3 x m6a.large passes; the aws-eks-cluster form says so.

gp_cost_denies(cost, env) := msgs if {
	msgs := deny with input as cost with data.request_environment as env
}

test_golden_path_ec2_cost_within_dev if {
	count(gp_cost_denies(data.samples.ec2_cost, "dev")) == 0
}

test_golden_path_ecs_cost_within_dev if {
	count(gp_cost_denies(data.samples.ecs_cost, "dev")) == 0
}

test_golden_path_eks_cost_within_dev if {
	count(gp_cost_denies(data.samples.eks_cost, "dev")) == 0
}

test_golden_path_eks_3_large_within_dev if {
	count(gp_cost_denies(data.samples.eks_cost_3_large, "dev")) == 0
}

test_golden_path_eks_4_large_over_dev if {
	gp_cost_denies(data.samples.eks_cost_4_large, "dev") == {"Estimated monthly cost $332.69 is over the dev limit of $300"}
}

test_golden_path_eks_4_large_within_staging if {
	count(gp_cost_denies(data.samples.eks_cost_4_large, "staging")) == 0
}

test_golden_path_eks_2_xlarge_over_dev if {
	gp_cost_denies(data.samples.eks_cost_2_xlarge, "dev") == {"Estimated monthly cost $329.49 is over the dev limit of $300"}
}

test_golden_path_eks_3_xlarge_over_dev if {
	gp_cost_denies(data.samples.eks_cost_3_xlarge, "dev") == {"Estimated monthly cost $457.23 is over the dev limit of $300"}
}

test_golden_path_eks_3_xlarge_within_staging if {
	count(gp_cost_denies(data.samples.eks_cost_3_xlarge, "staging")) == 0
}

test_golden_path_eks_4_xlarge_over_dev if {
	gp_cost_denies(data.samples.eks_cost_over_budget, "dev") == {"Estimated monthly cost $584.98 is over the dev limit of $300"}
}

# With AMD m6a prices 4 x m6a.xlarge (about $585) fits the staging budget of $600.
test_golden_path_eks_4_xlarge_within_staging if {
	count(gp_cost_denies(data.samples.eks_cost_over_budget, "staging")) == 0
}

test_golden_path_eks_4_xlarge_within_prod if {
	count(gp_cost_denies(data.samples.eks_cost_over_budget, "prod")) == 0
}
