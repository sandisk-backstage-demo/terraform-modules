package plancost

import rego.v1

ec2_plan(t) := {"resource_changes": [{"address": "aws_instance.this", "type": "aws_instance", "change": {"actions": ["create"], "after": {"instance_type": t}}}]}

nodes_plan(t, n) := {"resource_changes": [
	{"address": "aws_eks_cluster.this", "type": "aws_eks_cluster", "change": {"actions": ["create"], "after": {}}},
	{"address": "aws_eks_node_group.this", "type": "aws_eks_node_group", "change": {"actions": ["create"], "after": {"instance_types": [t], "scaling_config": [{"desired_size": n}]}}},
]}

test_ec2_within_dev_budget if {
	count(deny) == 0 with input as ec2_plan("t3a.large") with data.request_environment as "dev"
}

test_eks_small_within_dev_budget if {
	count(deny) == 0 with input as nodes_plan("m6a.large", 2) with data.request_environment as "dev"
}

test_eks_large_over_dev_budget if {
	count(deny) == 1 with input as nodes_plan("m6a.xlarge", 4) with data.request_environment as "dev"
}

test_eks_large_within_prod_budget if {
	count(deny) == 0 with input as nodes_plan("m6a.xlarge", 4) with data.request_environment as "prod"
}

test_destroy_not_counted if {
	plan := {"resource_changes": [{"address": "aws_instance.old", "type": "aws_instance", "change": {"actions": ["delete"], "after": null}}]}
	monthly_cost == 0 with input as plan
}
