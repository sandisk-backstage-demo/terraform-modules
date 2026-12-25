package main

import rego.v1

eks_nodes(types, min, max) := {"resource_changes": [{
	"address": "module.eks.aws_eks_node_group.this",
	"type": "aws_eks_node_group",
	"change": {"actions": ["create"], "after": {
		"instance_types": types,
		"scaling_config": [{"desired_size": min, "min_size": min, "max_size": max}],
	}},
}]}

test_eks_compliant_allowed if {
	count(deny) == 0 with input as eks_nodes(["m6i.large", "m6i.xlarge"], 2, 4)
}

test_eks_bad_instance_type_denied if {
	deny["module.eks.aws_eks_node_group.this: node instance type \"m6i.4xlarge\" is not approved. Allowed: m6i.large, m6i.xlarge"] with input as eks_nodes(["m6i.large", "m6i.4xlarge"], 2, 4)
}

test_eks_max_size_denied if {
	deny["module.eks.aws_eks_node_group.this: max_size 10 is above the limit of 4 nodes. Allowed: 2 to 4 nodes"] with input as eks_nodes(["m6i.large"], 2, 10)
}

test_eks_min_size_denied if {
	deny["module.eks.aws_eks_node_group.this: min_size 1 is below the minimum of 2 nodes. Allowed: 2 to 4 nodes"] with input as eks_nodes(["m6i.large"], 1, 4)
}

test_eks_max_limit_from_data if {
	count(deny) == 0 with input as eks_nodes(["m6i.large"], 2, 6) with data.eks_max_nodes as 6
}
