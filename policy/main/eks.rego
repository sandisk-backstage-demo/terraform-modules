package main

import rego.v1

# aws_eks_node_group: every instance type approved; node count within
# eks_min_nodes..eks_max_nodes (guide 3.4: 2 to 4).

eks_allowed_count := [sprintf("%v to %v nodes", [data.eks_min_nodes, data.eks_max_nodes])]

deny contains msg if {
	some rc in changes_of_type("aws_eks_node_group")
	some t in object.get(after(rc), "instance_types", [])
	not in_list(t, data.approved_eks_node_types)
	msg := format_msg(rc, sprintf("node instance type %q is not approved", [t]), data.approved_eks_node_types)
}

deny contains msg if {
	some rc in changes_of_type("aws_eks_node_group")
	max := after(rc).scaling_config[0].max_size
	max > data.eks_max_nodes
	msg := format_msg(rc, sprintf("max_size %v is above the limit of %v nodes", [max, data.eks_max_nodes]), eks_allowed_count)
}

deny contains msg if {
	some rc in changes_of_type("aws_eks_node_group")
	min := after(rc).scaling_config[0].min_size
	min < data.eks_min_nodes
	msg := format_msg(rc, sprintf("min_size %v is below the minimum of %v nodes", [min, data.eks_min_nodes]), eks_allowed_count)
}
